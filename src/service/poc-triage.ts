import { dirname } from "node:path";
import { ToolError } from "../kernel/errors";
import type { PocJobRequest, PocSource, PocTriage, Severity } from "./api";
import { FINDING_KEY } from "./poc-sources";
import { workExists, workRead, workWrite } from "./work-files";

export const COMMIT_SHA = /^[0-9a-f]{40}$/;
export const POC_JOB_ID = /^poc_[A-Za-z0-9-]+$/;

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "informational"];
export const RATINGS = ["high", "medium", "low", "informational"] as const;
export const VALIDITIES = ["valid", "partially_valid", "invalid"] as const;
export const TRUST_BOUNDARIES = ["trusted", "semi_trusted", "untrusted"] as const;
export const TRUST_BOUNDARY_SOURCES = ["threat_model", "user"] as const;
export const RATING_SOURCES = ["labels", "triage", "user"] as const;
export const CODEBASE_SOURCES = ["assets", "assets_majority", "user"] as const;
export const EXISTING_POC_KINDS = ["review_repo", "secstant_comment"] as const;

export type CodebaseSource = (typeof CODEBASE_SOURCES)[number];

export interface ExistingPoc {
  kind: (typeof EXISTING_POC_KINDS)[number];
  path?: string;
}

export interface TriageCodebase {
  key: string;
  path: string;
  repository: string;
  clone_url: string;
  commit_sha: string;
  worktree_commit_sha: string | null;
  confirmed_by_user: boolean;
}

export interface TriageFinding {
  finding_key: string;
  source: PocSource;
  codebase: string | null;
  codebase_source: CodebaseSource | null;
  quotes_match_commit: boolean | null;
  existing_poc: ExistingPoc[];
  regenerate: boolean;
  label_rating: { impact: string; likelihood: string; severity: string } | null;
  validity: string | null;
  impact: string | null;
  likelihood: string | null;
  severity: string | null;
  rating_source: string | null;
  entry_point: string | null;
  trust_boundary: string | null;
  trust_boundary_source: string | null;
  user_answer: string | null;
  overlaps: { decision?: unknown; [key: string]: unknown }[];
  rationale: string | null;
  impact_rationale: string | null;
  likelihood_rationale: string | null;
  requirements: string[] | null;
  issue_labels: string[] | null;
  open_questions: unknown[];
  selected: boolean;
  deselected_by?: "existing_poc" | "user" | null;
}

export interface TriageJob {
  codebase: string;
  poc_job_id: string | null;
  idempotency_key: string;
  request: PocJobRequest;
  confirmed_list_sha256: string;
}

export interface TriageFile {
  version: 1;
  min_severity: Severity;
  review_repo: { repository: string; checkout: string; ref: string; commit_sha: string; confirmed_by_user: boolean; issue_template?: { path: string; sha256: string } | null };
  codebases: TriageCodebase[];
  inputs: {
    issues: { state: "open"; numbers: number[] | null; labels: string[] };
    scans: { scan_id: string; commit_sha: string; codebase: string }[];
  };
  threat_model: { documents: { name: string; sha256: string; source: string }[]; includes_scan_guidance: boolean; confirmed_by_user: boolean };
  selection: { regenerate_existing_confirmed_by_user: boolean; list_confirmed_by_user: boolean };
  findings: TriageFinding[];
  jobs: TriageJob[];
}

export function readTriage(path: string): TriageFile {
  if (!workExists(dirname(path), path)) throw new ToolError("triage_not_found", `${path} does not exist`);
  const raw = workRead(dirname(path), path);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new ToolError("triage_unreadable", `${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const problems = shapeProblems(parsed);
  if (problems.length > 0) throw new ToolError("triage_invalid", `${path} is not a triage file:\n- ${problems.join("\n- ")}`, null, { problems });
  return parsed as TriageFile;
}

export function heldCodebases(triage: Pick<TriageFile, "jobs">): Set<string> {
  return new Set(triage.jobs.map((job) => job.codebase));
}

export function requestConflicts(triage: TriageFile): { codebase: string; pending: boolean; text: string }[] {
  const conflicts: { codebase: string; pending: boolean; text: string }[] = [];
  for (const job of triage.jobs) {
    const sent = new Map(job.request.findings.map((finding) => [finding.finding_key, finding]));
    const selected = triage.findings.filter((finding) => finding.selected && finding.codebase === job.codebase);
    const commit = triage.codebases.find((codebase) => codebase.key === job.codebase)?.commit_sha;
    const keys = new Set<string>();
    if (commit !== job.request.target.commit_sha) for (const key of sent.keys()) keys.add(key);
    for (const finding of selected) {
      const request = sent.get(finding.finding_key);
      if (!request || JSON.stringify(triageOf(finding)) !== JSON.stringify(request.triage)) keys.add(finding.finding_key);
    }
    for (const key of sent.keys()) if (!selected.some((finding) => finding.finding_key === key)) keys.add(key);
    if (keys.size === 0) continue;
    const listed = [...keys].sort().join(", ");
    conflicts.push(
      job.poc_job_id
        ? { codebase: job.codebase, pending: false, text: `${listed}: the request of ${job.codebase} is in PoC job ${job.poc_job_id} and cannot change` }
        : {
            codebase: job.codebase,
            pending: true,
            text: `${listed}: the PoC job request of ${job.codebase} is not confirmed yet. Restore these findings to match the stored request and run poc start to finish the submit, or check secstant poc list for a job it may have started and run poc start --abandon ${job.codebase}`,
          },
    );
  }
  return conflicts;
}

export function writeTriage(path: string, triage: TriageFile): void {
  const conflicts = requestConflicts(triage);
  if (conflicts.length > 0) {
    const problems = conflicts.map((conflict) => conflict.text);
    throw new ToolError(conflicts.some((conflict) => conflict.pending) ? "submit_pending" : "batch_started", `the triage file was not changed:\n- ${problems.join("\n- ")}`, null, { problems });
  }
  workWrite(dirname(path), path, `${JSON.stringify(triage, null, 2)}\n`);
}

function sentRequest(request: unknown, codebase: string): boolean {
  if (!isObject(request) || !isObject(request.target) || !Array.isArray(request.findings)) return false;
  const { format, target, findings } = request;
  const languages: readonly unknown[] | null = format === "rust-patch-v1" ? [undefined] : format === "patch-v2" ? ["rust", "go", "typescript", "python", "solidity"] : null;
  if (!languages) return false;
  return (
    target.label === codebase &&
    isObject(target.repository) &&
    typeof target.repository.clone_url === "string" &&
    typeof target.commit_sha === "string" &&
    COMMIT_SHA.test(target.commit_sha) &&
    findings.length > 0 &&
    findings.every((finding) => isObject(finding) && typeof finding.finding_key === "string" && isObject(finding.triage) && languages.includes(finding.language))
  );
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function shapeProblems(value: unknown): string[] {
  if (!isObject(value)) return ["the file holds no JSON object"];
  const problems: string[] = [];
  if (value.version !== 1) problems.push("version is not 1");
  for (const field of ["review_repo", "inputs", "threat_model", "selection"]) {
    if (!isObject(value[field])) problems.push(`${field} is missing`);
  }
  for (const field of ["codebases", "findings", "jobs"]) {
    if (!Array.isArray(value[field])) problems.push(`${field} is not a list`);
  }
  if (isObject(value.inputs)) {
    if (!isObject(value.inputs.issues)) problems.push("inputs.issues is missing");
    if (!Array.isArray(value.inputs.scans)) problems.push("inputs.scans is not a list");
  }
  if (isObject(value.threat_model) && !Array.isArray(value.threat_model.documents)) problems.push("threat_model.documents is not a list");
  if (isObject(value.review_repo)) {
    for (const field of ["repository", "checkout"]) {
      if (typeof value.review_repo[field] !== "string") problems.push(`review_repo.${field} is not text`);
    }
  }
  const commit = (field: string, value: unknown, nullable = false) => {
    if (!(nullable && value === null) && !(typeof value === "string" && COMMIT_SHA.test(value))) problems.push(`${field} is not a 40-character commit SHA`);
  };
  if (isObject(value.review_repo)) commit("review_repo.commit_sha", value.review_repo.commit_sha);
  if (Array.isArray(value.codebases)) {
    value.codebases.forEach((codebase, index) => {
      if (!isObject(codebase)) problems.push(`codebases[${index}] is not an object`);
      else {
        for (const field of ["key", "path", "repository", "clone_url"]) {
          if (typeof codebase[field] !== "string") problems.push(`codebases[${index}].${field} is not text`);
        }
        commit(`codebases[${index}].commit_sha`, codebase.commit_sha);
        commit(`codebases[${index}].worktree_commit_sha`, codebase.worktree_commit_sha ?? null, true);
      }
    });
  }
  if (isObject(value.inputs) && Array.isArray(value.inputs.scans)) {
    value.inputs.scans.forEach((scan, index) => commit(`inputs.scans[${index}].commit_sha`, isObject(scan) ? scan.commit_sha : undefined));
  }
  if (isObject(value.inputs) && isObject(value.inputs.issues)) {
    const { numbers, labels } = value.inputs.issues;
    if (numbers !== null && !(Array.isArray(numbers) && numbers.every((number) => Number.isInteger(number)))) problems.push("inputs.issues.numbers is neither null nor a list of numbers");
    if (!Array.isArray(labels) || labels.some((label) => typeof label !== "string")) problems.push("inputs.issues.labels is not a list of text");
  }
  if (isObject(value.threat_model) && Array.isArray(value.threat_model.documents)) {
    value.threat_model.documents.forEach((document, index) => {
      if (!isObject(document) || typeof document.name !== "string" || typeof document.sha256 !== "string" || typeof document.source !== "string") problems.push(`threat_model.documents[${index}] has no name, sha256 and source`);
    });
  }
  if (Array.isArray(value.findings)) {
    value.findings.forEach((finding, index) => {
      if (!isObject(finding)) {
        problems.push(`findings[${index}] is not an object`);
        return;
      }
      const label = typeof finding.finding_key === "string" ? finding.finding_key : `findings[${index}]`;
      if (typeof finding.finding_key !== "string") problems.push(`findings[${index}].finding_key is not text`);
      if (!isObject(finding.source)) problems.push(`${label}: source is missing`);
      for (const field of ["existing_poc", "overlaps", "open_questions"]) {
        if (!Array.isArray(finding[field])) problems.push(`${label}: ${field} is not a list`);
      }
      for (const field of ["selected", "regenerate"]) {
        if (typeof finding[field] !== "boolean") problems.push(`${label}: ${field} is not true or false`);
      }
      if (![undefined, null, "existing_poc", "user"].includes(finding.deselected_by as string)) problems.push(`${label}: deselected_by is not existing_poc, user or null`);
    });
  }
  if (Array.isArray(value.jobs)) {
    value.jobs.forEach((job, index) => {
      if (!isObject(job) || typeof job.codebase !== "string" || typeof job.idempotency_key !== "string") problems.push(`jobs[${index}] has no codebase and idempotency_key`);
      else if (job.poc_job_id !== null && !(typeof job.poc_job_id === "string" && POC_JOB_ID.test(job.poc_job_id))) problems.push(`jobs[${index}].poc_job_id is neither null nor a PoC job ID`);
      else if (job.request === undefined) problems.push(`jobs[${index}] has no request`);
      else if (!sentRequest(job.request, job.codebase)) problems.push(`jobs[${index}].request is not a PoC job request for ${job.codebase} with at least one finding`);
      else if (!(typeof job.confirmed_list_sha256 === "string" && /^[0-9a-f]{64}$/.test(job.confirmed_list_sha256))) problems.push(`jobs[${index}] has no confirmed_list_sha256, the hash of the list the user confirmed`);
    });
  }
  return problems;
}

function oneOf(value: unknown, allowed: readonly string[]): boolean {
  return typeof value === "string" && allowed.includes(value);
}

function text(value: unknown): boolean {
  return typeof value === "string" && value.trim() !== "";
}

export function severityRank(severity: string): number {
  const index = SEVERITIES.indexOf(severity as Severity);
  return index < 0 ? -1 : SEVERITIES.length - index;
}

export function ratingProblems(finding: TriageFinding): string[] {
  const key = finding.finding_key;
  const problems: string[] = [];
  if (!oneOf(finding.validity, VALIDITIES)) problems.push(`${key}: validity is not one of ${VALIDITIES.join(", ")}`);
  if (!oneOf(finding.impact, RATINGS)) problems.push(`${key}: impact is not one of ${RATINGS.join(", ")}`);
  if (!oneOf(finding.likelihood, RATINGS)) problems.push(`${key}: likelihood is not one of ${RATINGS.join(", ")}`);
  if (!oneOf(finding.severity, SEVERITIES)) problems.push(`${key}: severity is not one of ${SEVERITIES.join(", ")}`);
  const axes = [finding.impact, finding.likelihood, finding.severity];
  if (axes.includes("informational") && axes.some((value) => value !== "informational")) {
    problems.push(`${key}: the rating is informational on some axes and not on others, informational applies to all three axes of impact, likelihood and severity`);
  }
  if (!oneOf(finding.rating_source, RATING_SOURCES)) problems.push(`${key}: rating_source is not one of ${RATING_SOURCES.join(", ")}`);
  if (!text(finding.entry_point)) problems.push(`${key}: entry_point is empty`);
  if (!oneOf(finding.trust_boundary, TRUST_BOUNDARIES)) problems.push(`${key}: trust_boundary is not one of ${TRUST_BOUNDARIES.join(", ")}`);
  if (!oneOf(finding.trust_boundary_source, TRUST_BOUNDARY_SOURCES)) problems.push(`${key}: trust_boundary_source is not one of ${TRUST_BOUNDARY_SOURCES.join(", ")}`);
  if (finding.trust_boundary_source === "user" && !text(finding.user_answer)) problems.push(`${key}: trust_boundary_source is user but user_answer is empty`);
  if (finding.user_answer !== null && typeof finding.user_answer !== "string") problems.push(`${key}: user_answer is neither text nor null`);
  for (const field of ["rationale", "impact_rationale", "likelihood_rationale"] as const) {
    if (!text(finding[field])) problems.push(`${key}: ${field} is empty`);
  }
  if (!Array.isArray(finding.requirements) || finding.requirements.some((item) => !text(item))) problems.push(`${key}: requirements is not a list of text`);
  const labels = finding.label_rating;
  if (labels !== null && labels !== undefined) {
    if (!wellFormedLabelRating(finding)) {
      problems.push(`${key}: label_rating is not a rating of impact, likelihood and severity`);
    } else if ([labels.impact, labels.likelihood, labels.severity].includes("informational") && [labels.impact, labels.likelihood, labels.severity].some((value) => value !== "informational")) {
      problems.push(`${key}: label_rating is informational on one axis, so it is informational on all three`);
    }
  } else if (finding.source.kind === "issue" && finding.rating_source === "labels") {
    problems.push(`${key}: rating_source is labels but the issue has no label_rating, use triage or user`);
  }
  return problems;
}

export function wellFormedLabelRating(finding: TriageFinding): boolean {
  const labels = finding.label_rating;
  return isObject(labels) && oneOf(labels.impact, RATINGS) && oneOf(labels.likelihood, RATINGS) && oneOf(labels.severity, SEVERITIES);
}

export function isRated(finding: TriageFinding): boolean {
  return ratingProblems(finding).length === 0;
}

export function staticProblems(triage: TriageFile): string[] {
  const problems: string[] = [];
  if (!oneOf(triage.min_severity, SEVERITIES)) problems.push(`min_severity is not one of ${SEVERITIES.join(", ")}`);
  if (triage.review_repo.confirmed_by_user !== true) problems.push("the review repository is not confirmed by the user");
  if (triage.codebases.length === 0) problems.push("no codebase is confirmed");
  const keys = new Set<string>();
  for (const codebase of triage.codebases) {
    if (keys.has(codebase.key)) problems.push(`codebase ${codebase.key} appears twice`);
    keys.add(codebase.key);
    if (codebase.confirmed_by_user !== true) problems.push(`codebase ${codebase.key} is not confirmed by the user`);
    if (!/^https:\/\/github\.com\/[^/]+\/[^/]+$/.test(codebase.clone_url ?? "")) problems.push(`codebase ${codebase.key} has no https github.com clone_url`);
    if (!/^[0-9a-f]{40}$/.test(codebase.commit_sha ?? "")) problems.push(`codebase ${codebase.key} has no full commit_sha`);
  }
  if (triage.threat_model.confirmed_by_user !== true) problems.push("the threat model is not confirmed by the user");
  if (triage.threat_model.documents.length === 0) problems.push("the threat model has no documents");
  if (triage.selection.regenerate_existing_confirmed_by_user !== true) problems.push("the user has not answered which existing PoCs to regenerate");
  if (triage.selection.list_confirmed_by_user !== true) problems.push("the user has not confirmed the list of PoCs to generate");
  const seen = new Set<string>();
  for (const finding of triage.findings) {
    const key = String(finding.finding_key);
    if (!FINDING_KEY.test(key)) problems.push(`finding key ${key} does not match ${FINDING_KEY.source}`);
    if (seen.has(key)) problems.push(`finding key ${key} appears twice`);
    seen.add(key);
    if (!oneOf(finding.source.kind, ["issue", "scan_finding"])) problems.push(`${key}: source.kind is not issue or scan_finding`);
    if (!Array.isArray(finding.existing_poc) || finding.existing_poc.some((entry) => !oneOf(entry?.kind, EXISTING_POC_KINDS))) {
      problems.push(`${key}: existing_poc is not a list of ${EXISTING_POC_KINDS.join(" or ")} entries`);
    }
    if (typeof finding.selected !== "boolean") problems.push(`${key}: selected is not true or false`);
    if (typeof finding.regenerate !== "boolean") problems.push(`${key}: regenerate is not true or false`);
    if (!Array.isArray(finding.open_questions)) problems.push(`${key}: open_questions is not a list`);
    if (!Array.isArray(finding.overlaps)) problems.push(`${key}: overlaps is not a list`);
    if (finding.codebase_source !== null && !oneOf(finding.codebase_source, CODEBASE_SOURCES)) {
      problems.push(`${key}: codebase_source is not one of ${CODEBASE_SOURCES.join(", ")}`);
    }
    if (finding.source.kind === "scan_finding" && finding.label_rating !== null) problems.push(`${key}: label_rating is not null for a scan finding`);
    if (finding.source.kind === "issue" && finding.issue_labels !== null) problems.push(`${key}: issue_labels is not null for an issue`);
  }
  for (const job of triage.jobs) {
    if (!keys.has(job.codebase)) problems.push(`job entry names codebase ${job.codebase}, which is not confirmed`);
  }
  return problems;
}

export function triageOf(finding: TriageFinding): PocTriage {
  return {
    validity: finding.validity as PocTriage["validity"],
    impact: finding.impact as PocTriage["impact"],
    likelihood: finding.likelihood as PocTriage["likelihood"],
    severity: finding.severity as PocTriage["severity"],
    rating_source: finding.rating_source as PocTriage["rating_source"],
    entry_point: finding.entry_point as string,
    trust_boundary: finding.trust_boundary as PocTriage["trust_boundary"],
    trust_boundary_source: finding.trust_boundary_source as PocTriage["trust_boundary_source"],
    user_answer: finding.user_answer,
    rationale: finding.rationale as string,
    impact_rationale: finding.impact_rationale as string,
    likelihood_rationale: finding.likelihood_rationale as string,
    requirements: finding.requirements as string[],
  };
}

export function emptyFinding(findingKey: string, source: PocSource): TriageFinding {
  return {
    finding_key: findingKey,
    source,
    codebase: null,
    codebase_source: null,
    quotes_match_commit: null,
    existing_poc: [],
    regenerate: false,
    label_rating: null,
    validity: null,
    impact: null,
    likelihood: null,
    severity: null,
    rating_source: null,
    entry_point: null,
    trust_boundary: null,
    trust_boundary_source: null,
    user_answer: null,
    overlaps: [],
    rationale: null,
    impact_rationale: null,
    likelihood_rationale: null,
    requirements: null,
    issue_labels: null,
    open_questions: [],
    selected: false,
  };
}
