import { dirname, isAbsolute, resolve } from "node:path";
import { checkedToken } from "./github-token";
import type { McpServer, RegisteredTool } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { ToolError } from "../kernel/errors";
import type { CommandInput } from "../kernel/framework";
import { delay } from "../kernel/http";
import { askUser, canAskUser } from "../kernel/mcp";
import { printable } from "../kernel/output";
import { POC_JOB_STATUSES_DONE, withTargetAccessHint, type PocJob, type ServiceClient, type Severity } from "./api";
import { serviceUrlFor, type ServiceContext } from "./context";
import { pocAccess, readSignIn } from "./credentials";
import type { ServiceSession } from "./mcp";
import { retryableWaitError } from "./jobs";
import {
  COMMIT_CHOICES,
  COMMIT_SHA,
  MAJORITY_QUESTION,
  OVERLAP_DECISIONS,
  coveredFindings,
  fetchJobFiles,
  gather,
  inspectCodebases,
  labelDisagreement,
  minimumSeverity,
  notReadyCode,
  allStarted,
  planJobs,
  refreshExisting,
  listHash,
  lockBatch,
  refuseTracked,
  selectionList,
  seedFindings,
  submitJobs,
  triageProblems,
  writeContext,
  type Candidate,
  pendingRequestNotes,
  type ContextReport,
  type Gathered,
  type PocDeps,
} from "./poc";
import { quoted } from "./mcp-install";
import { FINDING_KEY, readIssues } from "./poc-sources";
import {
  CODEBASE_SOURCES,
  RATINGS,
  RATING_SOURCES,
  SEVERITIES,
  TRUST_BOUNDARIES,
  TRUST_BOUNDARY_SOURCES,
  VALIDITIES,
  heldCodebases,
  isRated,
  readTriage,
  writeTriage,
  type TriageFile,
  type TriageFinding,
} from "./poc-triage";

export const POC_MCP_INSTRUCTIONS =
  "PoC tools generate Rust, Go, TypeScript, Python and Solidity proof of concept tests for open issues of a review repository and for the findings of a scan. A finding's language comes from its in-target code references: .rs or .go decides first; otherwise test references are dropped when the finding has product code in TypeScript, Python or Solidity, and the remaining references with a snippet decide when they name one new language, then all remaining references. A finding naming none or more than one new language gives poc_language_unclear. Run them from a local checkout of the review repository. Start with secstant_poc_context and follow the `next` of each result. Ask the user every question a `next` names and never answer for them. Triage every candidate before secstant_poc_start. Post only through secstant_poc_issues_post after the user approved the drafts. Review repository access uses SECSTANT_REVIEW_GITHUB_TOKEN or else the user's gh login, which SECSTANT_GH_LOGIN=off disables. When neither exists, give the user the pre-filled token link from the error or tell them to run gh auth login. Never ask the user to paste a token into the conversation.";

export const POC_WAIT_TEXT =
  " A wait_id poc:<id> waits for a PoC job, and poc:<id>,<id> for several. It ends when every job has completed, failed or been cancelled. A PoC job takes an hour or more.";

const FINDINGS_PAGE = 50;
const MAX_FINDINGS_PAGE = 200;
export const POC_POLL_MS = 15_000;

export class PocGate {
  private readonly tools: RegisteredTool[] = [];
  private readonly listeners: ((open: boolean) => void)[] = [];
  private current: boolean;

  constructor(initial: boolean) {
    this.current = initial;
  }

  get open(): boolean {
    return this.current;
  }

  add(tool: RegisteredTool): RegisteredTool {
    this.tools.push(tool);
    if (!this.current) tool.disable();
    return tool;
  }

  onChange(listener: (open: boolean) => void): void {
    this.listeners.push(listener);
    listener(this.current);
  }

  sync(open: boolean): void {
    if (open === this.current) return;
    this.current = open;
    for (const tool of this.tools) {
      if (open) tool.enable();
      else tool.disable();
    }
    for (const listener of this.listeners) listener(open);
  }
}

export function cachedPocAccess(input: CommandInput): boolean {
  try {
    return pocAccess(readSignIn(serviceUrlFor(input.string("service"))));
  } catch {
    return false;
  }
}

function absolutePath(value: string, what: string): string {
  const given = value.trim();
  if (!isAbsolute(given)) throw new ToolError("invalid_argument", `${what} ${given} is not an absolute path`);
  return resolve(given);
}

function triagePathArg(value: string): string {
  const path = absolutePath(value, "triage_path");
  refuseTracked(path);
  return path;
}

function dialogs(server: McpServer, session: ServiceSession): boolean {
  return session.dialogsWork && canAskUser(server);
}

function deps(context: ServiceContext): PocDeps {
  return { fetch, service: () => context.service() };
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

const DIALOG_FAILED = "This client could not show the confirmation dialog.";

function unanswered(answer: "declined" | "closed" | "timeout", session: ServiceSession): string {
  if (answer === "declined") return "The user did not confirm.";
  return answer === "closed" ? "The confirmation dialog was closed without an answer." : `The confirmation dialog got no answer within ${Math.round(session.answerMs / 1000)} seconds.`;
}


function repositoriesQuestion(report: ContextReport): string {
  const chosen = report.codebases.filter((entry) => report.selected_codebases.includes(entry.key));
  return printable(
    [
      `Use the review repository ${report.review_repo.repository} at ${report.review_repo.ref} (${report.review_repo.commit_sha.slice(0, 12)}) with these codebases?`,
      ...chosen.map((entry) => {
        const commit = readTriageCommit(report, entry.key);
        const differs = entry.worktree_differs ? `, checked out at ${entry.worktree_commit_sha!.slice(0, 12)}` : "";
        return `${entry.key}: ${entry.repository} @ ${commit.slice(0, 12)}${differs}`;
      }),
    ].join("\n"),
  );
}

function readTriageCommit(report: ContextReport, key: string): string {
  return readTriage(report.triage_path).codebases.find((entry) => entry.key === key)!.commit_sha;
}

function threatModelQuestion(report: ContextReport): string {
  return printable(`Use these files as the threat model of the PoC batch?\n${report.documents.map((document) => `${document.name} (${document.source})`).join("\n")}`);
}

function contextNext(report: ContextReport, outcome: string[], asking: boolean): string {
  const triage = readTriage(report.triage_path);
  const steps: string[] = [...outcome];
  const again = `call secstant_poc_context again with checkout, dir ${report.work_dir} and the answers`;
  const confirmations = asking && (!report.confirmed.review_repo || !report.confirmed.codebases || !report.confirmed.threat_model);
  const open = confirmations || report.missing_documents.includes("testing-configuration.md");
  if (!report.work_dir_ignored) steps.push(`Tell the user that git does not ignore the work directory ${report.work_dir}, so its files can be committed by mistake.`);
  if (!report.confirmed.review_repo || !report.confirmed.codebases) {
    const chosen = triage.codebases.map((entry) => `${entry.key} (${entry.repository} @ ${entry.commit_sha.slice(0, 12)})`).join(", ");
    const others = report.codebases.filter((entry) => !report.selected_codebases.includes(entry.key)).map((entry) => entry.key);
    steps.push(
      `${asking ? "Ask the user to confirm" : "Show the user"} the review repository ${report.review_repo.repository}, its branch ${report.review_repo.ref} at ${report.review_repo.commit_sha.slice(0, 12)}, and the codebases ${chosen}.${others.length > 0 ? ` The other submodules are ${others.join(", ")}, which the user can add through codebases.` : ""}`,
    );
    const differing = report.codebases.filter((entry) => report.selected_codebases.includes(entry.key) && entry.worktree_differs);
    for (const entry of differing) {
      steps.push(
        `The checked-out commit of ${entry.key} is ${entry.worktree_commit_sha!.slice(0, 12)}, which differs from the commit ${entry.commit_sha.slice(0, 12)} recorded at HEAD. Tell the user that the recorded commit is used unless they choose the checked-out one, which is codebase_commits {"${entry.key}": "checked_out"}.`,
      );
    }
  }
  if (open && !report.scan) {
    steps.push(
      "Ask the user which input to use. The open issues of the review repository are the default. The user can add the findings of a completed scan of one codebase, which is scan_id. The user can also start a new scan of a codebase first, which is new_scan with its codebase key.",
    );
  } else if (open && report.scan?.commit_differs) {
    const pinned = triage.codebases.find((entry) => entry.key === report.scan!.codebase)!.commit_sha;
    steps.push(
      `Scan ${report.scan.scan_id} ran on ${report.scan.repository} at ${report.scan.commit_sha.slice(0, 12)}, and the codebase ${report.scan.codebase} is pinned at ${pinned.slice(0, 12)}. Ask the user which commit the PoCs run on. The pinned commit is the default, and the scan's commit is codebase_commits {"${report.scan.codebase}": "scan"}.`,
    );
  }
  if (report.missing_documents.includes("testing-configuration.md")) {
    steps.push(
      `docs/testing-configuration.md is missing from the review repository. Draft it from each codebase at its pinned commit, with one section per codebase naming its build profile, features, presets or forks and setting defaults. Show the draft to the user. When they confirm it, write it to a file and pass its absolute path as testing_configuration. Tell the user to commit the file to the review repository as docs/testing-configuration.md.`,
    );
  }
  const otherMissing = report.missing_documents.filter((name) => name !== "testing-configuration.md");
  if (otherMissing.length > 0) steps.push(`The review repository has no ${otherMissing.map((name) => `docs/${name}`).join(" or ")}. Tell the user, because the threat model lacks it.`);
  if (!report.confirmed.threat_model) {
    const names = report.documents.map((document) => `${document.name} (${document.source})`).join(", ") || "no file";
    if (report.scan?.guidance_present && !triage.threat_model.includes_scan_guidance) {
      steps.push(
        `Scan ${report.scan.scan_id} has guidance. Ask the user whether the threat model is ${names} alone, or with the scan's guidance added as scan-guidance.md, which is with_scan_guidance true.`,
      );
    } else if (asking) {
      steps.push(`Ask the user whether ${names} are the threat model. Ask it for every batch, even when the user confirmed the same files before.`);
    }
  }
  if (open && asking) {
    steps.push(
      `Ask the user the questions above in the conversation, except the two confirmations. Then ${again}: codebases, codebase_commits, scan_id, with_scan_guidance or testing_configuration as the user chose, with user_confirmed_repositories and user_confirmed_threat_model true. That call shows the user a dialog for each confirmation, so do not ask for them in the conversation.`,
    );
  } else if (open) {
    steps.push(`Then ${again}: codebases, codebase_commits, scan_id, with_scan_guidance or testing_configuration as the user chose.`);
  } else {
    steps.push(`Call secstant_poc_findings with triage_path ${report.triage_path} to list the candidates.`);
  }
  if (!asking) {
    steps.push(
      `This client shows no dialogs, so the user confirms the review repository, the codebases and the threat model in a terminal. secstant poc start --triage ${quoted(report.triage_path)} asks them before it starts any job.`,
    );
  }
  return steps.join(" ");
}

function newScanNext(scans: { codebase: string; repository: string; ref: string }[]): string {
  const offered = scans.map((scan) => `${scan.repository} at commit ${scan.ref}`).join(" and ");
  return [
    "The user chose a new scan. It runs on the user's own Secstant account, takes a credit hold like any scan and takes hours.",
    `Offer ${offered}, the repository and pinned commit of the codebase, as in \`scans\`.`,
    "Ask the user for scope, base and guidance as for any scan, then call secstant_estimate_create with repository and ref from `scans` and the user's answers.",
    "Follow the `next` of its results to secstant_scan_start, which asks the user to confirm the cost.",
    "When the scan has completed, call secstant_poc_context with checkout and scan_id to start the PoC batch with its findings.",
  ].join(" ");
}


function candidateRow(candidate: Candidate, recorded: TriageFinding | undefined) {
  return {
    finding_key: candidate.finding_key,
    source: candidate.source.kind,
    title: candidate.title,
    labels: candidate.labels,
    codebase: recorded?.codebase ?? candidate.codebase,
    codebase_source: recorded?.codebase_source ?? candidate.codebase_source,
    existing_poc: candidate.existing_poc,
    ...(candidate.source.kind === "scan_finding" ? { assets_overlaps: candidate.overlaps } : {}),
    excluded: candidate.excluded,
    selected: recorded?.selected ?? false,
    rated: recorded ? isRated(recorded) : false,
    quotes_match_commit: candidate.quotes_match_commit,
    open_questions: recorded?.open_questions ?? [],
  };
}

function candidateDetail(candidate: Candidate, recorded: TriageFinding | undefined) {
  return {
    ...candidateRow(candidate, recorded),
    source: candidate.source,
    html_url: candidate.html_url,
    severity: candidate.severity,
    body: candidate.body,
    code_references: candidate.code_references,
    fence_checks: candidate.fence_checks,
    mapping_questions: candidate.mapping_questions,
    details: candidate.details,
    triage: recorded ?? null,
  };
}

function triageGuide(triage: TriageFile): string {
  const documents = triage.threat_model.documents.map((document) => document.name).join(", ");
  return [
    "Triage every candidate that is not excluded with secstant_poc_triage, in batches.",
    `Judge validity, impact and likelihood against the threat model in the work directory's threat-model folder (${documents}), and set severity from them as the review repository's documents rate it.`,
    "For an issue, record label_rating from its labels and the review repository's own rating documents, and start with rating_source labels. An informational label gives informational on all three axes. An issue with no impact or likelihood labels has label_rating null and rating_source triage.",
    "Record the entry point and the trust boundary from the threat model with trust_boundary_source threat_model.",
    `Set selected false for a finding rated below the batch's minimum severity ${triage.min_severity}.`,
    "When the threat model does not name the entry point, or does not say whether that boundary is trusted, ask the user and record their words in user_answer with trust_boundary_source user.",
  ].join(" ");
}

function findingsNext(gathered: Gathered, rows: ReturnType<typeof candidateRow>[], scanFindings: number): string {
  const recorded = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
  const active = rows.filter((row) => !row.excluded);
  const steps: string[] = [];
  const unrated = active.filter((row) => !row.rated);
  if (unrated.length > 0) steps.push(`${plural(unrated.length, "candidate")} still need triage. Pass keys to read their full text. ${triageGuide(gathered.triage)}`);
  steps.push(...questionSteps(gathered.triage.findings.filter((finding) => active.some((row) => row.finding_key === finding.finding_key))));
  const skipped = rows.filter((row) => row.excluded);
  if (skipped.length > 0) {
    steps.push(`${plural(skipped.length, "issue")} already have a PoC and are skipped. Do not triage them. secstant_poc_start asks the user whether to regenerate any of them.`);
  }
  if (scanFindings > 0) {
    steps.push(
      "Each scan finding lists in assets_overlaps the issues whose Assets name a file it references, and each of them needs a decision. Also compare each scan finding with the review repository's issues in review_issues, open and closed. Record each issue that describes the same bug in overlaps with its number and decision null, then ask the user per overlap whether to attach the PoC to that issue, file a new issue or drop the finding, and record attach, new_issue or drop.",
    );
  }
  if (steps.length === 0 || active.every((row) => recorded.get(row.finding_key) && isRated(recorded.get(row.finding_key)!))) {
    steps.push(`When every candidate is triaged and no question is open, call secstant_poc_start with triage_path.`);
  }
  return steps.join(" ");
}

function refreshNext(notes: readonly string[]): string {
  return notes.length > 0 ? `Tell the user that new PoCs on the review repository changed the selection: ${notes.join("; ")}. ` : "";
}

function questionSteps(findings: readonly TriageFinding[]): string[] {
  const steps: string[] = [];
  const majority = findings.filter((finding) => finding.open_questions.some((question) => String(question).startsWith(MAJORITY_QUESTION)));
  if (majority.length > 0) {
    steps.push(
      `${majority.map((finding) => finding.finding_key).join(", ")} name two codebases and default to the codebase most of their Assets paths name. Show the user one table of these findings with the default codebase of each and ask for one confirmation. Then clear that question with secstant_poc_triage, or for a finding the user moves, set codebase and codebase_source user.`,
    );
  }
  const asked = findings.filter((finding) => finding.open_questions.some((question) => !String(question).startsWith(MAJORITY_QUESTION)));
  if (asked.length > 0) {
    steps.push(
      `Ask the user each open question in conversation: ${asked.map((finding) => `${finding.finding_key} (${finding.open_questions.filter((question) => !String(question).startsWith(MAJORITY_QUESTION)).join("; ")})`).join(", ")}. A tie between codebases, an unknown codebase key, a missing Assets section or code absent at the pinned commit is answered by the codebase the user names, recorded as codebase with codebase_source user, or by dropping the finding with selected false. Clear each answered question with secstant_poc_triage.`,
    );
  }
  const disagreements = findings.filter(labelDisagreement);
  if (disagreements.length > 0) {
    steps.push(
      `The triage differs from the labels for ${disagreements.map((finding) => `${finding.finding_key} (labels ${finding.label_rating!.severity}, impact ${finding.label_rating!.impact}, likelihood ${finding.label_rating!.likelihood}; triage ${finding.validity}, ${finding.severity}, impact ${finding.impact}, likelihood ${finding.likelihood})`).join(", ")}. Tell the user each difference with the triage rationale, and ask whether to keep the labels, take the triage rating or drop the issue. Record the rating the user chose with rating_source user, or selected false for a drop. When the user keeps the labels of an issue the triage found invalid, also set validity valid. Taking the triage rating of an invalid issue drops it.`,
    );
  }
  const overlaps = findings.filter((finding) => finding.overlaps.some((overlap) => !OVERLAP_DECISIONS.includes(overlap?.decision as (typeof OVERLAP_DECISIONS)[number])));
  if (overlaps.length > 0) {
    steps.push(
      `${overlaps.map((finding) => finding.finding_key).join(", ")} overlap filed issues with no decision. Ask the user per overlap whether to attach the PoC to that issue, file a new issue or drop the finding, and record attach, new_issue or drop.`,
    );
  }
  return steps;
}


const ratingSchema = z.object({ impact: z.enum(RATINGS), likelihood: z.enum(RATINGS), severity: z.enum(SEVERITIES as [Severity, ...Severity[]]) });

const triageEntry = z.object({
  finding_key: z.string().regex(FINDING_KEY).describe("Key of a candidate from secstant_poc_findings"),
  codebase: z.string().optional().describe("Codebase key, only to answer a mapping question"),
  codebase_source: z.enum(CODEBASE_SOURCES).optional().describe("user when the user named the codebase"),
  validity: z.enum(VALIDITIES).optional(),
  impact: z.enum(RATINGS).optional(),
  likelihood: z.enum(RATINGS).optional(),
  severity: z.enum(SEVERITIES as [Severity, ...Severity[]]).optional(),
  rating_source: z.enum(RATING_SOURCES).optional().describe("labels, triage, or user once the user decided between the labels and the triage"),
  label_rating: ratingSchema.nullable().optional().describe("For an issue, the rating its labels give"),
  entry_point: z.string().optional(),
  trust_boundary: z.enum(TRUST_BOUNDARIES).optional(),
  trust_boundary_source: z.enum(TRUST_BOUNDARY_SOURCES).optional(),
  user_answer: z.string().nullable().optional().describe("The user's own words when trust_boundary_source is user"),
  rationale: z.string().optional(),
  impact_rationale: z.string().optional(),
  likelihood_rationale: z.string().optional(),
  requirements: z.array(z.string()).optional(),
  issue_labels: z.array(z.string()).nullable().optional().describe("For a scan finding, the review repository's label names for a new issue"),
  overlaps: z
    .array(z.object({ issue: z.number().int().min(1), decision: z.enum(OVERLAP_DECISIONS).nullable() }))
    .optional()
    .describe("Issues of the review repository that describe the same bug as a scan finding"),
  open_questions: z.array(z.string()).optional().describe("Questions still open. Set it without an answered question to clear that question"),
  selected: z.boolean().optional().describe("false to drop a finding. An issue with an existing PoC is selected only through secstant_poc_start"),
});

type TriageEntry = z.infer<typeof triageEntry>;

function applyEntry(triage: TriageFile, entry: TriageEntry): void {
  const finding = triage.findings.find((candidate) => candidate.finding_key === entry.finding_key);
  if (!finding) throw new ToolError("unknown_finding", `${entry.finding_key} is not a candidate of this batch, call secstant_poc_findings first`);
  const { finding_key: _key, ...fields } = entry;
  if (fields.codebase !== undefined && !triage.codebases.some((codebase) => codebase.key === fields.codebase)) {
    throw new ToolError("invalid_argument", `${entry.finding_key}: ${fields.codebase} is not a confirmed codebase`);
  }
  if (fields.label_rating && finding.source.kind !== "issue") throw new ToolError("invalid_argument", `${entry.finding_key}: label_rating is only for an issue`);
  if (fields.issue_labels && finding.source.kind !== "scan_finding") throw new ToolError("invalid_argument", `${entry.finding_key}: issue_labels is only for a scan finding`);
  if (fields.overlaps && finding.source.kind !== "scan_finding") throw new ToolError("invalid_argument", `${entry.finding_key}: overlaps are only for a scan finding`);
  if (fields.selected === true && finding.existing_poc.length > 0 && !finding.selected) {
    throw new ToolError("invalid_argument", `${entry.finding_key} already has a PoC, secstant_poc_start asks the user whether to regenerate it`);
  }
  const wasSelected = finding.selected;
  Object.assign(finding, fields);
  if (finding.selected) finding.deselected_by = null;
  else if (wasSelected) finding.deselected_by = "user";
  if (finding.existing_poc.length > 0) finding.regenerate = finding.selected;
}

function triageReport(triagePath: string, triage: TriageFile, recorded: number) {
  const active = triage.findings.filter((finding) => !(finding.existing_poc.length > 0 && !finding.selected));
  const left = active.filter((finding) => !isRated(finding)).map((finding) => finding.finding_key);
  const steps: string[] = [];
  if (left.length > 0) steps.push(`${plural(left.length, "candidate")} still need triage: ${left.join(", ")}. ${triageGuide(triage)}`);
  steps.push(...questionSteps(active));
  if (steps.length === 0) steps.push("Every candidate is triaged and no question is open. Call secstant_poc_start with triage_path.");
  return {
    triage_path: triagePath,
    recorded,
    candidates: active.length,
    rated: active.length - left.length,
    left,
    selected: triage.findings.filter((finding) => finding.selected).map((finding) => finding.finding_key),
    open_questions: active.filter((finding) => finding.open_questions.length > 0).map((finding) => ({ finding_key: finding.finding_key, questions: finding.open_questions })),
    undecided_overlaps: active
      .filter((finding) => finding.overlaps.some((overlap) => !OVERLAP_DECISIONS.includes(overlap?.decision as (typeof OVERLAP_DECISIONS)[number])))
      .map((finding) => finding.finding_key),
    label_disagreements: active.filter(labelDisagreement).map((finding) => ({
      finding_key: finding.finding_key,
      labels: finding.label_rating,
      triage: { validity: finding.validity, impact: finding.impact, likelihood: finding.likelihood, severity: finding.severity },
    })),
    next: steps.join(" "),
  };
}


function startQuestion(list: ReturnType<typeof selectionList>, skipped: number): string {
  const regenerated = list.filter((entry) => entry.regenerate);
  const rated = list.filter((entry) => entry.rating !== null);
  const jobs = new Set(list.map((entry) => entry.codebase)).size;
  return printable(
    [
      `Generate PoCs for ${plural(list.length, "finding")} as ${plural(jobs, "job")}, one per codebase? ${plural(skipped, "issue")} with an existing PoC ${skipped === 1 ? "is" : "are"} skipped.`,
      ...list.map((entry) => `${entry.finding_key} ${entry.severity} ${entry.codebase}${entry.regenerate ? " (regenerate)" : ""}: ${entry.title}`),
      `Issues whose existing PoC is regenerated: ${regenerated.map((entry) => entry.finding_key).join(", ") || "none"}.`,
      rated.length > 0
        ? `Ratings set by the user: ${rated.map((entry) => `${entry.finding_key} impact ${entry.rating!.impact}, likelihood ${entry.rating!.likelihood}, severity ${entry.rating!.severity}`).join("; ")}.`
        : "Ratings set by the user: none.",
    ].join("\n"),
  );
}

function skippedCount(gathered: Gathered): number {
  const selected = new Set(gathered.triage.findings.filter((finding) => finding.selected).map((finding) => finding.finding_key));
  return coveredFindings(gathered).filter((candidate) => !selected.has(candidate.finding_key)).length;
}

function pocWaitId(ids: readonly string[]): string {
  return `poc:${ids.join(",")}`;
}


export function parsePocWaitId(waitId: string): string[] | null {
  if (!waitId.startsWith("poc:")) return null;
  const ids = waitId.slice(4).split(",").map((id) => id.trim());
  if (ids.length === 0 || ids.some((id) => !/^poc_[A-Za-z0-9-]+$/.test(id))) throw new ToolError("invalid_argument", `${waitId} is not a wait_id, expected poc:<id> or poc:<id>,<id>`);
  return [...new Set(ids)];
}

function jobSummary(job: PocJob) {
  return {
    poc_job_id: job.id,
    status: job.status,
    target: job.target,
    finding_count: job.findings.length,
    counts: job.counts,
    estimated_completion_seconds: POC_JOB_STATUSES_DONE.has(job.status) ? null : job.estimated_completion_seconds,
    error: job.error ? withTargetAccessHint(job.error, job.target.repository) : job.error,
  };
}

export async function waitForPocJobs(
  service: ServiceClient,
  ids: readonly string[],
  timeoutSeconds: number,
  signal: AbortSignal,
  pollMs: number,
): Promise<Record<string, unknown>> {
  const waitId = pocWaitId(ids);
  const timeout = AbortSignal.timeout(timeoutSeconds * 1000);
  const combined = AbortSignal.any([signal, timeout]);
  const latest = new Map<string, PocJob>();
  try {
    for (;;) {
      for (const id of ids) {
        if (latest.has(id) && POC_JOB_STATUSES_DONE.has(latest.get(id)!.status)) continue;
        try {
          latest.set(id, await service.getPocJob(id, { signal: combined }));
        } catch (error) {
          if (combined.aborted || !retryableWaitError(error)) throw error;
        }
      }
      if (ids.every((id) => latest.has(id) && POC_JOB_STATUSES_DONE.has(latest.get(id)!.status))) {
        return {
          wait_id: waitId,
          status: "ended",
          jobs: ids.map((id) => jobSummary(latest.get(id)!)),
          next: "Every PoC job has ended. Call secstant_poc_get with the batch's triage_path to save the PoC files and read the verdicts.",
        };
      }
      await delay(pollMs, combined);
    }
  } catch (error) {
    signal.throwIfAborted();
    if (!timeout.aborted) throw error;
    return {
      wait_id: waitId,
      status: "running",
      jobs: ids.map((id) => (latest.has(id) ? jobSummary(latest.get(id)!) : { poc_job_id: id, status: "unknown" })),
      next: `Call secstant_wait again with wait_id ${waitId}. The jobs keep running on the service if this session ends, and secstant_poc_get reads them later.`,
    };
  }
}


export function registerPocTools(server: McpServer, session: ServiceSession): void {
  const gate = session.pocGate;

  gate.add(
    server.registerTool(
      "secstant_poc_context",
      {
        title: "Start a PoC batch from a review checkout",
        description:
          "Needs a sign-in with PoC access. Reads a local checkout of a review repository: its origin, branch and commit, its submodules as candidate codebases with repository and recorded commit, its issue templates and the threat-model documents docs/trust-boundaries.md, docs/impact.md and docs/testing-configuration.md at HEAD. Writes the work directory of a PoC batch with its triage.json and returns triage_path, which every later PoC tool takes. " +
          "Codebases named by the Assets paths of open issues are chosen by default. Takes an optional completed scan as a second input. new_scan returns the repository and commit to scan first, without writing anything. " +
          "The user confirms the review repository, the codebases and the threat model. When the client shows dialogs, the tool asks them. Otherwise secstant poc start asks them when the user runs it in a terminal. Follow the `next` of the result. " +
          POC_MCP_INSTRUCTIONS,
        inputSchema: {
          checkout: z.string().min(1).describe("Absolute path of the local checkout of the review repository"),
          dir: z.string().optional().describe("Absolute path of the batch's work directory. Pass the returned work_dir on every later call for the same batch"),
          codebases: z.array(z.string()).optional().describe("Submodule keys to use (default: the submodules named by Assets paths of open issues)"),
          codebase_commits: z
            .record(z.string(), z.union([z.enum(COMMIT_CHOICES), z.string().regex(COMMIT_SHA)]))
            .optional()
            .describe("Per codebase key, the commit the PoCs run on: recorded (default, the commit recorded at HEAD), checked_out, scan, or a 40-character commit SHA the user named"),
          scan_id: z.string().optional().describe("A completed scan of one codebase whose findings join the open issues as input"),
          with_scan_guidance: z.boolean().optional().describe("Add the scan's guidance to the threat model as scan-guidance.md, as the user chose"),
          testing_configuration: z.string().optional().describe("Absolute path of the testing configuration the user confirmed, when docs/testing-configuration.md is missing"),
          new_scan: z.array(z.string()).min(1).optional().describe("Codebase keys the user wants a new scan of before the PoC batch"),
          user_confirmed_repositories: z.boolean().optional().describe("Show the user the dialog that confirms the review repository, its branch and the codebases with their commits. A client without dialogs records no confirmation"),
          user_confirmed_threat_model: z.boolean().optional().describe("Show the user the dialog that confirms the threat-model documents. A client without dialogs records no confirmation"),
        },
      },
      (args, { signal, requestId }) =>
        session.run(async (context) => {
          const checkout = absolutePath(args.checkout, "checkout");
          if (args.new_scan) {
            const inspected = await inspectCodebases(checkout, deps(context));
            const scans = args.new_scan.map((key) => {
              const entry = inspected.codebases.find((candidate) => candidate.key === key);
              if (!entry) throw new ToolError("unknown_codebase", `${key} is not a submodule key of ${inspected.checkout.repository}, the keys are ${inspected.codebases.map((candidate) => candidate.key).join(", ")}`);
              if (!entry.repository) throw new ToolError("codebase_not_github", `submodule ${entry.path} does not point at a github.com repository`);
              return { codebase: key, repository: entry.repository, ref: entry.commit_sha };
            });
            return { status: "new_scan", review_repo: inspected.checkout.repository, scans, next: newScanNext(scans) };
          }
          const asking = dialogs(server, session);
          const report = await writeContext(
            {
              checkout,
              codebases: args.codebases ?? [],
              scanId: args.scan_id,
              testingConfiguration: args.testing_configuration === undefined ? undefined : absolutePath(args.testing_configuration, "testing_configuration"),
              withScanGuidance: args.with_scan_guidance === true,
              dir: args.dir === undefined ? undefined : absolutePath(args.dir, "dir"),
              commits: args.codebase_commits,
              confirm: { reviewRepo: false, codebases: false, threatModel: false },
            },
            deps(context),
          );
          const outcome: string[] = [];
          if (asking && (args.user_confirmed_repositories || args.user_confirmed_threat_model)) {
            const triage = readTriage(report.triage_path);
            const questions: ["repositories" | "threat_model", string][] = [
              ...(args.user_confirmed_repositories ? [["repositories", repositoriesQuestion(report)] as ["repositories", string]] : []),
              ...(args.user_confirmed_threat_model ? [["threat_model", threatModelQuestion(report)] as ["threat_model", string]] : []),
            ];
            for (const [what, question] of questions) {
              const answer = await askUser(server, question, { signal, requestId, timeoutMs: session.answerMs });
              if (answer === "unavailable") {
                session.dialogsWork = false;
                outcome.push(`${DIALOG_FAILED} Nothing was confirmed.`);
                break;
              }
              const confirmed = answer === "accepted";
              if (what === "repositories") {
                triage.review_repo.confirmed_by_user = confirmed;
                for (const codebase of triage.codebases) codebase.confirmed_by_user = confirmed;
                report.confirmed.review_repo = confirmed;
                report.confirmed.codebases = confirmed;
              } else {
                triage.threat_model.confirmed_by_user = confirmed;
                report.confirmed.threat_model = confirmed;
              }
              if (!confirmed) outcome.push(`${unanswered(answer, session)} The ${what === "repositories" ? "review repository and codebases are" : "threat model is"} not confirmed. Ask the user what to change.`);
            }
            writeTriage(report.triage_path, triage);
          }
          return { ...report, next: contextNext(report, outcome, dialogs(server, session)) };
        }),
    ),
  );

  gate.add(
    server.registerTool(
      "secstant_poc_findings",
      {
        title: "List the candidates of a PoC batch",
        description:
          "Needs a sign-in with PoC access. Lists the candidates of a PoC batch: the open issues of the review repository that pass the batch's issue filter, and the findings of the batch's scan. Adds new candidates to triage.json with their codebase mapping, existing PoCs and open questions. " +
          `An issue with a pocs/<number>-* directory or an earlier Secstant PoC comment is excluded by default and needs no triage. Pages ${FINDINGS_PAGE} at a time. Pass keys to read the full text of those candidates, which triage needs. issues and labels change the batch's issue filter. With a scan input it also returns review_issues, every issue of the review repository open or closed, for the overlap check.`,
        inputSchema: {
          triage_path: z.string().min(1).describe("triage_path from secstant_poc_context"),
          issues: z.array(z.number().int().min(1)).optional().describe("Only these issue numbers"),
          labels: z.array(z.string()).optional().describe("Only issues with all of these labels"),
          include_covered: z.boolean().optional().describe("List issues that already have a PoC as candidates"),
          keys: z.array(z.string()).max(MAX_FINDINGS_PAGE).optional().describe("Finding keys whose full text to return"),
          offset: z.number().int().min(0).optional(),
          limit: z.number().int().min(1).max(MAX_FINDINGS_PAGE).optional().describe(`Number of candidates (default ${FINDINGS_PAGE})`),
        },
        annotations: { openWorldHint: true },
      },
      (args) =>
        session.run(async (context) => {
          const triagePath = triagePathArg(args.triage_path);
          const pending: string[] = [];
          if (args.issues !== undefined || args.labels !== undefined) {
            const triage = readTriage(triagePath);
            pending.push(...pendingRequestNotes(triage));
            triage.inputs.issues = { state: "open", numbers: args.issues && args.issues.length > 0 ? args.issues : null, labels: args.labels ?? [] };
            writeTriage(triagePath, triage);
          }
          const options = { includeCovered: args.include_covered === true };
          let gathered = await gather(triagePath, deps(context), options);
          const refreshed = refreshExisting(gathered);
          const changes = [...refreshed.notes];
          const added = seedFindings(gathered, changes);
          if (added > 0 || refreshed.changed.length > 0) writeTriage(triagePath, gathered.triage);
          if (refreshed.changed.length > 0) gathered = await gather(triagePath, deps(context), options);
          const recorded = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
          const rows = gathered.candidates.map((candidate) => candidateRow(candidate, recorded.get(candidate.finding_key)));
          const byKey = new Map(gathered.candidates.map((candidate) => [candidate.finding_key, candidate]));
          const full = (args.keys ?? []).map((key) => {
            const candidate = byKey.get(key);
            if (!candidate) throw new ToolError("unknown_finding", `${key} is not a candidate of this batch`);
            return candidateDetail(candidate, recorded.get(key));
          });
          const scanFindings = gathered.candidates.filter((candidate) => candidate.source.kind === "scan_finding").length;
          let reviewIssues: { number: number; title: string; open: boolean; labels: string[] }[] | null = null;
          if (scanFindings > 0) {
            const repository = gathered.triage.review_repo.repository;
            const openNumbers = new Set((await readIssues(repository, "open", fetch)).map((issue) => issue.number));
            reviewIssues = (await readIssues(repository, "all", fetch)).map((issue) => ({ number: issue.number, title: issue.title, open: openNumbers.has(issue.number), labels: issue.labels }));
          }
          const offset = args.offset ?? 0;
          const shown = rows.slice(offset, offset + (args.limit ?? FINDINGS_PAGE));
          const more = Math.max(0, rows.length - offset - shown.length);
          return {
            triage_path: triagePath,
            added_to_triage: added,
            total: rows.length,
            excluded: rows.filter((row) => row.excluded).length,
            candidates: shown,
            more_candidates: more,
            next_offset: more > 0 ? offset + shown.length : null,
            ...(full.length > 0 ? { full } : {}),
            ...(reviewIssues ? { review_issues: reviewIssues } : {}),
            ...(changes.length > 0 ? { selection_changes: changes } : {}),
            ...(pending.length > 0 ? { pending_requests: pending } : {}),
            next: `${pending.length > 0 ? `Tell the user that the new inputs leave a pending request as it is: ${pending.join("; ")}. ` : ""}${refreshNext(changes)}${more > 0 ? `${more} more candidates: call again with offset ${offset + shown.length}. ` : ""}${findingsNext(gathered, rows, scanFindings)}`,
          };
        }),
    ),
  );

  gate.add(
    server.registerTool(
      "secstant_poc_triage",
      {
        title: "Record the triage of PoC candidates",
        description:
          "Needs a sign-in with PoC access. Records the triage of candidates in triage.json, a batch at a time, and checks every value against its enumeration. Fields left out keep their value. " +
          "Returns the candidates left to triage, open questions, undecided overlaps and the issues whose triage differs from their labels, each with the question to ask the user. Any change sends the selection back to the user for confirmation at secstant_poc_start. After the jobs started, only overlap decisions can change, as the drafts ask for them.",
        inputSchema: {
          triage_path: z.string().min(1).describe("triage_path from secstant_poc_context"),
          findings: z.array(triageEntry).min(1).describe("One entry per candidate, with the fields to record"),
        },
      },
      (args) =>
        session.run(async () => {
          const triagePath = triagePathArg(args.triage_path);
          const triage = readTriage(triagePath);
          const held = heldCodebases(triage);
          const frozen = (entry: (typeof args.findings)[number]) => {
            const recorded = triage.findings.find((finding) => finding.finding_key === entry.finding_key);
            return [recorded?.codebase, entry.codebase].some((codebase) => typeof codebase === "string" && held.has(codebase));
          };
          const changed = args.findings
            .filter(frozen)
            .flatMap((entry) => Object.keys(entry).filter((field) => field !== "finding_key" && field !== "overlaps").map((field) => `${entry.finding_key}.${field}`));
          if (changed.length > 0) throw new ToolError("batch_started", `a PoC job request of their codebase is sent, only overlap decisions can change, not ${changed.join(", ")}`);
          for (const entry of args.findings) applyEntry(triage, entry);
          if (args.findings.some((entry) => !frozen(entry))) triage.selection.list_confirmed_by_user = false;
          writeTriage(triagePath, triage);
          return triageReport(triagePath, triage, args.findings.length);
        }),
    ),
  );

  gate.add(
    server.registerTool(
      "secstant_poc_start",
      {
        title: "Start PoC jobs for a triaged batch",
        description:
          "Needs a sign-in with PoC access. Starts the PoC jobs of a triaged batch, one job per codebase. Refuses while a candidate is not triaged, a question is open, an overlap is undecided or a selected finding has no code reference in its codebase, and returns the problems. " +
          "Takes Rust, Go, TypeScript, Python and Solidity findings. In-target .rs or .go files decide the language first. Otherwise test references are dropped when the finding has product code in TypeScript, Python or Solidity; the remaining references with a snippet decide when they name one new language, then all remaining references; a finding naming none of the five or more than one new language returns not_ready with code poc_language_unclear. For an issue, the user can edit its Assets to name files of one language, or drop the finding with selected false. " +
          "First asks, through `next`, which issues with an existing PoC to regenerate: pass the keys the user chose in regenerate, [] for none. Then returns the full list of PoCs with list_sha256. Calling it with list_sha256 asks the user to confirm the list in a dialog and submits only when they accept. A client without dialogs gets the command the user runs in a terminal to start the jobs, and nothing is submitted. " +
          "PoC jobs take no credit from the account. Returns wait_id poc:<id> for secstant_wait.",
        inputSchema: {
          triage_path: z.string().min(1).describe("triage_path from secstant_poc_context"),
          min_severity: z.enum(SEVERITIES as [Severity, ...Severity[]]).optional().describe("Lowest severity to start (default: the batch's min_severity)"),
          regenerate: z.array(z.string()).optional().describe("The user's answer to which issues with an existing PoC to regenerate, [] for none"),
          list_sha256: z.string().optional().describe("list_sha256 of the list the user is asked to confirm"),
          dialog_not_shown: z.boolean().optional().describe("Only after a not_started result, when the user says that no dialog appeared. Returns the command the user runs in a terminal to start the jobs"),
        },
        annotations: { openWorldHint: true },
      },
      (args, { signal, requestId }) =>
        session.run(async (context) => {
          const triagePath = triagePathArg(args.triage_path);
          const load = () => gather(triagePath, deps(context), { includeCovered: false });
          let gathered: Gathered;
          let refreshed: ReturnType<typeof refreshExisting> = { changed: [], notes: [] };
          const nothing = "Nothing was started.";
          const severityOption = (minSeverity: Severity, triage: TriageFile) => (minSeverity === triage.min_severity ? "" : ` --min-severity ${minSeverity}`);
          const outcome = async (): Promise<{ next: string } & Record<string, unknown>> => {
            gathered = await load();
            refreshed = refreshExisting(gathered);
            if (refreshed.changed.length > 0) {
              writeTriage(triagePath, gathered.triage);
              gathered = await load();
            }
            const minSeverity = minimumSeverity(args.min_severity, gathered.triage);
            if (allStarted(gathered)) {
              const ids = gathered.triage.jobs.flatMap((job) => (job.poc_job_id ? [job.poc_job_id] : []));
              return { status: "already_started", jobs: gathered.triage.jobs.map(({ codebase, poc_job_id }) => ({ codebase, poc_job_id })), wait_id: pocWaitId(ids), next: `The batch has started its jobs. Call secstant_wait with wait_id ${pocWaitId(ids)}.` };
            }
            const held = heldCodebases(gathered.triage);
            const covered = coveredFindings(gathered).filter((candidate) => !(candidate.codebase && held.has(candidate.codebase)));
            if (args.regenerate !== undefined) {
              const chosen = new Set(args.regenerate);
              for (const key of chosen) {
                if (!covered.some((candidate) => candidate.finding_key === key)) throw new ToolError("invalid_argument", `${key} is not an issue with an existing PoC`);
              }
              for (const candidate of covered) {
                const finding = gathered.triage.findings.find((entry) => entry.finding_key === candidate.finding_key);
                if (!finding) continue;
                finding.selected = chosen.has(candidate.finding_key);
                finding.deselected_by = finding.selected ? null : finding.deselected_by === "user" ? "user" : "existing_poc";
                finding.regenerate = finding.selected;
              }
              gathered.triage.selection = { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: false };
              writeTriage(triagePath, gathered.triage);
              gathered = await load();
            } else if (!gathered.triage.selection.regenerate_existing_confirmed_by_user) {
              if (covered.length > 0) {
                return {
                  status: "regenerate_question",
                  covered: covered.map((candidate) => ({ finding_key: candidate.finding_key, title: candidate.title, existing_poc: candidate.existing_poc })),
                  next: `${nothing} ${plural(covered.length, "issue")} already have a PoC and are skipped by default. Show the user the list in \`covered\` with each existing PoC and ask which, if any, to regenerate. Then call secstant_poc_start with regenerate set to the keys the user chose, or [] for none. A regenerated issue needs triage first.`,
                };
              }
              gathered.triage.selection.regenerate_existing_confirmed_by_user = true;
              writeTriage(triagePath, gathered.triage);
            }

            const problems = triageProblems(gathered, { minSeverity }).blocking.filter((problem) => dialogs(server, session) || !problem.endsWith("is not confirmed by the user"));
            if (problems.length > 0) {
              return {
                status: "not_ready",
                code: notReadyCode(problems),
                problems,
                next: `${nothing} Resolve each problem with secstant_poc_triage, asking the user every question it names, then call secstant_poc_start again. ${questionSteps(gathered.triage.findings).join(" ")}`.trim(),
              };
            }
            const list = selectionList(gathered);
            if (list.length === 0) return { status: "not_ready", code: "nothing_selected", problems: ["no finding is selected"], next: `${nothing} Tell the user that no finding is selected.` };
            const skipped = skippedCount(gathered);
            const hash = listHash(list, minSeverity);
            const jobs = new Set(list.map((entry) => entry.codebase)).size;
            const listed = { findings: list, finding_count: list.length, job_count: jobs, skipped_existing: skipped, min_severity: minSeverity, list_sha256: hash };
            const terminal = `secstant poc start --triage ${quoted(triagePath)}${severityOption(minSeverity, gathered.triage)}`;
            const inTerminal = (reason: string) => ({
              status: "run_in_terminal",
              ...listed,
              command: terminal,
              next: `${reason} ${nothing} Show the user the full list: ${plural(list.length, "finding")} as ${plural(jobs, "job")}, one per codebase, with ${plural(skipped, "issue")} with an existing PoC skipped. This client cannot ask the user to confirm the list, so the user starts the jobs in a terminal. Give the user this command to run themselves: ${terminal}. It shows the list and asks for their confirmation. Do not run it for them.`,
            });
            if (args.list_sha256 !== hash) {
              if (!dialogs(server, session)) return inTerminal("This client shows no confirmation dialogs.");
              const changed = args.list_sha256 !== undefined ? "The list changed since list_sha256 was issued. " : "";
              return {
                status: "confirmation_required",
                ...listed,
                next: `${nothing} ${changed}Call secstant_poc_start with list_sha256 ${hash}. That call shows the user a dialog with the full list and starts only when they accept, so do not ask for the same confirmation in the conversation.`,
              };
            }

            const answered = session.unconfirmedKeys.get(hash);
            if (args.dialog_not_shown) {
              if (answered === "declined") {
                throw new ToolError("confirmation_declined", `the user declined this list in the confirmation dialog, so dialog_not_shown cannot confirm it. ${nothing}`);
              }
              return inTerminal("The confirmation dialog did not appear.");
            }
            if (!dialogs(server, session)) return inTerminal(DIALOG_FAILED);
            const answer = await askUser(server, startQuestion(list, skipped), { signal, requestId, timeoutMs: session.answerMs });
            if (answer === "unavailable") {
              session.dialogsWork = false;
              return inTerminal(DIALOG_FAILED);
            }
            if (answer !== "accepted") {
              session.unconfirmedKeys.set(hash, answer);
              return {
                status: "not_started",
                reason: `${unanswered(answer, session)} ${nothing}`,
                ...listed,
                next: "Tell the user that no PoC job was started, ask whether to change the selection or show the confirmation again, and end your turn. Do not ask whether a dialog appeared. Only if the user says on their own that none appeared, add dialog_not_shown: true.",
              };
            }
            gathered = await load();
            if (listHash(selectionList(gathered), minSeverity) !== hash) {
              return { status: "not_ready", code: "triage_incomplete", problems: ["the selection changed during the confirmation"], next: `${nothing} Call secstant_poc_start again.` };
            }
            gathered.triage.selection.list_confirmed_by_user = true;
            writeTriage(triagePath, gathered.triage);
            gathered = await load();
            const remaining = triageProblems(gathered, { minSeverity });
            const all = [...remaining.blocking, ...remaining.selection];
            if (all.length > 0 || listHash(selectionList(gathered), minSeverity) !== hash) {
              return { status: "not_ready", code: notReadyCode(all), problems: all.length > 0 ? all : ["the selection changed during the confirmation"], next: `${nothing} Call secstant_poc_start again.` };
            }
            const planned = await planJobs(triagePath, gathered, { minSeverity, targetToken: checkedToken(process.env.SECSTANT_GITHUB_TOKEN, "SECSTANT_GITHUB_TOKEN") ?? null, fetch });
            const results = await submitJobs(triagePath, planned, await context.service());
            const ids = results.map((result) => result.poc_job_id);
            return {
              status: "started",
              jobs: results,
              wait_id: pocWaitId(ids),
              next: `Before you call another tool, tell the user that ${plural(results.length, "PoC job")} started on ${results.map((result) => `${result.codebase} (${plural(result.finding_count, "finding")} on ${result.instances === null ? "its" : result.instances} instance${result.instances === 1 ? "" : "s"})`).join(", ")}, and that they keep running on the service if this session ends. Then call secstant_wait with wait_id ${pocWaitId(ids)}.`,
            };
          };
          const release = lockBatch(triagePath, "secstant_poc_start");
          let result: Awaited<ReturnType<typeof outcome>>;
          try {
            result = await outcome();
          } finally {
            release();
          }
          return refreshed.notes.length > 0 ? { ...result, selection_changes: refreshed.notes, next: `${refreshNext(refreshed.notes)}${result.next}` } : result;
        }),
    ),
  );

  gate.add(
    server.registerTool(
      "secstant_poc_get",
      {
        title: "Show the PoC results of a batch",
        description:
          "Needs a sign-in with PoC access. Reads the PoC jobs of a batch, returns the status and verdict of each finding, and saves the PoC files of every finding that has them to pocs/<finding key>/ in the work directory. Also returns each rating the user changed from an issue's labels, for the summary.",
        inputSchema: {
          triage_path: z.string().min(1).describe("triage_path from secstant_poc_context"),
        },
        annotations: { openWorldHint: true },
      },
      (args) =>
        session.run(async (context) => {
          const triagePath = triagePathArg(args.triage_path);
          const triage = readTriage(triagePath);
          const started = triage.jobs.filter((job) => job.poc_job_id);
          if (started.length === 0) throw new ToolError("no_jobs", "the batch has started no PoC job, call secstant_poc_start");
          const service = await context.service();
          const titles = new Map<string, string>();
          const jobs = [];
          for (const entry of started) {
            const { job, findings } = await fetchJobFiles(service, entry.poc_job_id!, dirname(triagePath));
            for (const finding of job.findings) titles.set(finding.finding_key, finding.title);
            jobs.push({
              codebase: entry.codebase,
              ...jobSummary(job),
              model: job.model,
              cost_usd: job.cost_usd,
              findings: job.findings.map((finding) => {
                const saved = findings.find((candidate) => candidate.finding_key === finding.finding_key);
                return {
                  finding_key: finding.finding_key,
                  title: finding.title,
                  status: finding.status,
                  severity: finding.severity,
                  verdict_reason: finding.verdict_reason,
                  error: finding.error,
                  directory: saved?.directory ?? null,
                  files: saved?.files ?? [],
                  ...(saved?.environment_note === undefined ? {} : { environment_note: saved.environment_note }),
                };
              }),
            });
          }
          const running = jobs.filter((job) => !POC_JOB_STATUSES_DONE.has(job.status));
          const findings = jobs.flatMap((job) => job.findings);
          const confirmed = findings.filter((finding) => finding.status === "confirmed").map((finding) => finding.finding_key);
          const notConfirmed = findings.filter((finding) => finding.status !== "confirmed").map(({ finding_key, status, verdict_reason, error }) => ({ finding_key, status, verdict_reason, error }));
          const ratingChanges = triage.findings
            .filter((finding) => finding.selected && finding.rating_source === "user" && finding.label_rating)
            .filter((finding) => finding.label_rating!.severity !== finding.severity || finding.label_rating!.impact !== finding.impact || finding.label_rating!.likelihood !== finding.likelihood)
            .map((finding) => ({
              finding_key: finding.finding_key,
              labels: finding.label_rating,
              in_force: { severity: finding.severity, impact: finding.impact, likelihood: finding.likelihood },
            }));
          const ids = started.map((job) => job.poc_job_id!);
          const next =
            running.length > 0
              ? `${plural(running.length, "job")} still running. Call secstant_wait with wait_id ${pocWaitId(ids)}, then secstant_poc_get again.`
              : [
                  "Every job has ended.",
                  confirmed.length > 0 ? `Call secstant_poc_issue_drafts with triage_path to render the drafts of the ${plural(confirmed.length, "confirmed finding")}.` : "No finding is confirmed, so nothing is drafted or posted.",
                  "In the summary to the user, list every finding that is not confirmed with its status and verdict reason, because it gets no post, and each rating in rating_changes that the user changed from an issue's labels.",
                ].join(" ");
          return {
            triage_path: triagePath,
            wait_id: pocWaitId(ids),
            jobs,
            confirmed,
            not_confirmed: notConfirmed,
            rating_changes: ratingChanges,
            next,
          };
        }),
    ),
  );
}
