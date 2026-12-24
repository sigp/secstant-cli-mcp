import { createHash, randomBytes } from "node:crypto";
import { closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { ToolError, annotated } from "../kernel/errors";
import { workExists, workLock, workMkdir, workRead, workWrite } from "./work-files";
import { parseRepository, readAdvertisement } from "./github";
import { COLLABORATOR_NOTES, targetAccessHint } from "./github-token";
import { SecstantApiError } from "../kernel/http";
import {
  newIdempotencyKey,
  type PocCodeReference,
  type PocFindingRequest,
  type PocJob,
  type PocJobAccepted,
  type PocJobRequest,
  type PocSource,
  type ServiceClient,
  type Severity,
  type PocScanFindings,
  type PocLanguage,
} from "./api";
import {
  FINDING_KEY,
  checkFences,
  findingLanguage,
  isTestReference,
  newLanguages,
  issueKey,
  issueReferences,
  mapIssue,
  markerKeys,
  overlappingIssues,
  parseIssueBody,
  labelRatingProblems,
  quotesMatch,
  ratingLabel,
  unknownLevelLabels,
  readIssueComments,
  readIssues,
  scanCandidate,
  splitKey,
  type FenceCheck,
  type Issue,
  type MappingQuestion,
  type Overlap,
  type ParsedIssue,
} from "./poc-sources";
import {
  COMMIT_SHA,
  SEVERITIES,
  emptyFinding,
  heldCodebases,
  isRated,
  wellFormedLabelRating,
  ratingProblems,
  readTriage,
  POC_JOB_ID,
  requestConflicts,
  severityRank,
  staticProblems,
  triageOf,
  writeTriage,
  type ExistingPoc,
  type TriageCodebase,
  type TriageFile,
  type TriageFinding,
} from "./poc-triage";
import {
  THREAT_MODEL_DOCUMENTS,
  git,
  isIgnored,
  listAt,
  readAt,
  hasCommit,
  readCheckout,
  readSubmodules,
  reviewPocDirectories,
  type Checkout,
  type Submodule,
} from "./review-repo";

export { COMMIT_SHA };

export const WORK_ROOT = "secstant-poc";
export const TRIAGE_FILE = "triage.json";
export const THREAT_MODEL_DIR = "threat-model";
export const POC_FILE_NAMES: ReadonlySet<string> = new Set(["README.md", "test.patch", "fix.patch", "config", "issue.json", "pinned.out", "fixed.out", "upstream.patch"]);
const SCAN_GUIDANCE = "scan-guidance.md";

export interface PocDeps {
  fetch: typeof fetch;
  service: () => Promise<ServiceClient>;
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf-8").digest("hex");
}

export function cleanEnvironmentNote(note: string): string {
  return note.replace(/[\u0000-\u001f\u007f-\u009f]/g, "");
}

function batchId(): string {
  const now = new Date();
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}-${randomBytes(2).toString("hex")}`;
}

export function findTriagePath(start: string, explicit: string | undefined): string {
  const path = latestTriagePath(start, explicit);
  refuseTracked(path);
  return path;
}

function latestTriagePath(start: string, explicit: string | undefined): string {
  if (explicit) return resolve(explicit);
  const checkout = readCheckout(start);
  const root = join(checkout.top, WORK_ROOT);
  const batches = existsSync(root)
    ? readdirSync(root)
        .filter((name) => existsSync(join(root, name, TRIAGE_FILE)))
        .sort()
    : [];
  const latest = batches.at(-1);
  if (!latest) throw new ToolError("triage_not_found", `no ${WORK_ROOT}/<batch>/${TRIAGE_FILE} in ${checkout.top}, run: secstant poc context`);
  return join(root, latest, TRIAGE_FILE);
}

export interface CodebaseCandidate {
  key: string;
  path: string;
  repository: string | null;
  clone_url: string | null;
  commit_sha: string;
  worktree_commit_sha: string | null;
  worktree_differs: boolean;
  preselected: boolean;
}

export interface ContextOptions {
  checkout: string;
  codebases: string[];
  scanId?: string;
  testingConfiguration?: string;
  withScanGuidance: boolean;
  dir?: string;
  commits?: Record<string, CommitChoice | string>;
  confirm: { reviewRepo: boolean; codebases: boolean; threatModel: boolean };
}

export const COMMIT_CHOICES = ["recorded", "checked_out", "scan"] as const;
export type CommitChoice = (typeof COMMIT_CHOICES)[number];

export interface ContextReport {
  triage_path: string;
  work_dir: string;
  work_dir_ignored: boolean;
  review_repo: { repository: string; checkout: string; ref: string; commit_sha: string };
  codebases: CodebaseCandidate[];
  skipped_submodules: string[];
  selected_codebases: string[];
  issue_templates: string[];
  documents: { name: string; sha256: string; source: string }[];
  missing_documents: string[];
  scan: { scan_id: string; repository: string; commit_sha: string; codebase: string; commit_differs: boolean; guidance_present: boolean } | null;
  confirmed: { review_repo: boolean; codebases: boolean; threat_model: boolean };
}

function issueKeys(issues: readonly Issue[]): Set<string> {
  const keys = new Set<string>();
  for (const issue of issues) {
    const parsed = parseIssueBody(issue.body);
    for (const path of [...parsed.assets, ...parsed.fences.map((fence) => fence.path)]) keys.add(splitKey(path).key);
  }
  return keys;
}

function codebaseCandidates(submodules: readonly Submodule[], named: ReadonlySet<string>): CodebaseCandidate[] {
  return submodules.map((submodule) => ({
    key: submodule.key,
    path: submodule.path,
    repository: submodule.repository,
    clone_url: submodule.cloneUrl,
    commit_sha: submodule.commitSha,
    worktree_commit_sha: submodule.worktreeCommitSha,
    worktree_differs: submodule.worktreeCommitSha !== null && submodule.worktreeCommitSha !== submodule.commitSha,
    preselected: named.has(submodule.key),
  }));
}

export async function inspectCodebases(
  checkoutPath: string,
  deps: Pick<PocDeps, "fetch">,
): Promise<{ checkout: Checkout; codebases: CodebaseCandidate[]; skipped: string[]; issues: Issue[] }> {
  const checkout = readCheckout(checkoutPath);
  const { submodules, skipped } = readSubmodules(checkout);
  const issues = await readIssues(checkout.repository, "open", deps.fetch);
  return { checkout, codebases: codebaseCandidates(submodules, issueKeys(issues)), skipped, issues };
}

const TESTING_CONFIGURATION_LIMIT = 256 * 1024;

function testingConfiguration(given: string): { name: string; text: string; source: string } {
  const path = resolve(given);
  let stat;
  try {
    stat = lstatSync(path);
  } catch {
    throw new ToolError("invalid_argument", `the testing configuration ${path} does not exist`);
  }
  if (stat.isSymbolicLink()) throw new ToolError("invalid_argument", `the testing configuration ${path} is a symbolic link, give the file it points to`);
  if (!stat.isFile()) throw new ToolError("invalid_argument", `the testing configuration ${path} is not a regular file`);
  if (!path.endsWith(".md")) throw new ToolError("invalid_argument", `the testing configuration ${path} is not a .md file`);
  if (stat.size > TESTING_CONFIGURATION_LIMIT) throw new ToolError("invalid_argument", `the testing configuration ${path} has ${stat.size} bytes, more than ${TESTING_CONFIGURATION_LIMIT}`);
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let bytes: Buffer;
  try {
    bytes = readFileSync(fd);
  } finally {
    closeSync(fd);
  }
  if (bytes.length > TESTING_CONFIGURATION_LIMIT) throw new ToolError("invalid_argument", `the testing configuration ${path} has more than ${TESTING_CONFIGURATION_LIMIT} bytes`);
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new ToolError("invalid_argument", `the testing configuration ${path} is not valid UTF-8`);
  }
  return { name: "testing-configuration.md", text, source: realpathSync(path) };
}

function prepareWorkDir(checkout: Checkout, workDir: string): void {
  const root = join(checkout.top, WORK_ROOT);
  const rel = relative(root, workDir);
  if (!rel.startsWith("..") && !isAbsolute(rel)) {
    workMkdir(checkout.top, root);
    if (!workExists(root, join(root, ".gitignore"))) workWrite(root, join(root, ".gitignore"), "*\n");
    workMkdir(root, workDir);
    return;
  }
  mkdirSync(workDir, { recursive: true, mode: 0o700 });
  if (lstatSync(workDir).isSymbolicLink()) throw new ToolError("symlink_refused", `${workDir} is a symbolic link, the work directory takes no links`);
}

export async function writeContext(options: ContextOptions, deps: PocDeps): Promise<ContextReport> {
  const { checkout, codebases, skipped } = await inspectCodebases(options.checkout, deps);
  const wanted = options.codebases.length > 0 ? options.codebases : codebases.filter((entry) => entry.preselected).map((entry) => entry.key);
  if (wanted.length === 0) throw new ToolError("no_codebase", "no open issue names a submodule in its Assets paths, name the codebases with --codebase <key>");
  for (const key of Object.keys(options.commits ?? {})) {
    if (!wanted.includes(key)) throw new ToolError("unknown_codebase", `a commit is chosen for ${key}, which is not one of the chosen codebases (${wanted.join(", ")})`);
  }
  const selected: TriageCodebase[] = wanted.map((key) => {
    const entry = codebases.find((candidate) => candidate.key === key);
    if (!entry) throw new ToolError("unknown_codebase", `${key} is not a submodule key of ${checkout.repository}, the keys are ${codebases.map((candidate) => candidate.key).join(", ") || "none"}`);
    if (!entry.clone_url || !entry.repository) throw new ToolError("codebase_not_github", `submodule ${entry.path} does not point at a github.com repository`);
    return {
      key: entry.key,
      path: entry.path,
      repository: entry.repository,
      clone_url: entry.clone_url,
      commit_sha: entry.commit_sha,
      worktree_commit_sha: entry.worktree_commit_sha,
      confirmed_by_user: options.confirm.codebases,
    };
  });

  const workDir = options.dir ? resolve(options.dir) : join(checkout.top, WORK_ROOT, batchId());
  const triagePath = join(workDir, TRIAGE_FILE);
  prepareWorkDir(checkout, workDir);
  const existing = workExists(workDir, triagePath) ? readTriage(triagePath) : null;
  const previous = existing && existing.review_repo.repository.toLowerCase() === checkout.repository.toLowerCase() ? existing : null;
  if (existing && existing.jobs.length > 0) {
    throw new ToolError("batch_started", `the batch in ${workDir} has started or is submitting jobs, run poc context without --dir to start a new batch`);
  }

  let scan: PocScanFindings | null = null;
  let scanReport: ContextReport["scan"] = null;
  if (options.scanId) {
    scan = await (await deps.service()).pocScanFindings(options.scanId);
    const codebase = selected.find((entry) => entry.repository.toLowerCase() === scan!.repository.name.toLowerCase());
    if (!codebase) {
      throw new ToolError("scan_not_a_codebase", `scan ${scan.scan_id} is of ${scan.repository.name}, which is not one of the chosen codebases (${selected.map((entry) => entry.repository).join(", ")})`);
    }
    scanReport = {
      scan_id: scan.scan_id,
      repository: scan.repository.name,
      commit_sha: scan.repository.commit_sha,
      codebase: codebase.key,
      commit_differs: scan.repository.commit_sha !== codebase.commit_sha,
      guidance_present: Boolean(scan.guidance?.trim()),
    };
  }
  for (const codebase of selected) {
    const choice = options.commits?.[codebase.key] ?? "recorded";
    if (choice === "recorded") continue;
    const chosen = COMMIT_SHA.test(choice)
      ? choice
      : choice === "checked_out"
        ? codebase.worktree_commit_sha
        : choice === "scan" && scanReport?.codebase === codebase.key
          ? scanReport.commit_sha
          : null;
    if (!COMMIT_SHA.test(choice) && !(COMMIT_CHOICES as readonly string[]).includes(choice)) {
      throw new ToolError("invalid_argument", `the commit of ${codebase.key} is ${choice}, expected recorded, checked_out, scan or a 40-character commit SHA`);
    }
    if (!chosen) {
      throw new ToolError(
        "commit_unavailable",
        choice === "checked_out" ? `${codebase.path} is not checked out, so it has no checked-out commit` : `no scan of ${codebase.key} is an input, so it has no scan commit`,
      );
    }
    if (!hasCommit(checkout, codebase, chosen)) {
      throw new ToolError("commit_unavailable", `${codebase.path} does not have commit ${chosen}, run: git -C ${codebase.path} fetch`);
    }
    codebase.commit_sha = chosen;
  }
  if (scanReport) scanReport.commit_differs = scanReport.commit_sha !== selected.find((entry) => entry.key === scanReport!.codebase)!.commit_sha;
  if (options.withScanGuidance && !scanReport?.guidance_present) {
    throw new ToolError("no_scan_guidance", options.scanId ? `scan ${options.scanId} has no guidance to add` : "--with-scan-guidance needs --scan <scan-id>");
  }

  const documents: { name: string; text: string; source: string }[] = [];
  const missing: string[] = [];
  for (const name of THREAT_MODEL_DOCUMENTS) {
    const text = readAt(checkout, checkout.commitSha, `docs/${name}`);
    if (name === "testing-configuration.md" && options.testingConfiguration) {
      if (text !== null) {
        throw new ToolError("invalid_argument", `the review repository has docs/${name}, which is the testing configuration, so leave the testing configuration option out`);
      }
      documents.push(testingConfiguration(options.testingConfiguration));
      continue;
    }
    if (text === null) missing.push(name);
    else documents.push({ name, text, source: `docs/${name}` });
  }
  if (options.withScanGuidance && scan?.guidance) documents.push({ name: SCAN_GUIDANCE, text: scan.guidance, source: `scan ${scan.scan_id}` });

  for (const document of documents) workWrite(workDir, join(workDir, THREAT_MODEL_DIR, document.name), document.text);

  const triage: TriageFile = {
    version: 1,
    min_severity: previous?.min_severity ?? "medium",
    review_repo: {
      repository: checkout.repository,
      checkout: checkout.top,
      ref: checkout.ref,
      commit_sha: checkout.commitSha,
      confirmed_by_user: options.confirm.reviewRepo,
      ...(previous?.review_repo.issue_template ? { issue_template: previous.review_repo.issue_template } : {}),
    },
    codebases: selected,
    inputs: {
      issues: previous?.inputs.issues ?? { state: "open", numbers: null, labels: [] },
      scans: scanReport ? [{ scan_id: scanReport.scan_id, commit_sha: scanReport.commit_sha, codebase: scanReport.codebase }] : [],
    },
    threat_model: {
      documents: documents.map((document) => ({ name: document.name, sha256: sha256(document.text), source: document.source })),
      includes_scan_guidance: documents.some((document) => document.name === SCAN_GUIDANCE),
      confirmed_by_user: options.confirm.threatModel,
    },
    selection: { regenerate_existing_confirmed_by_user: false, list_confirmed_by_user: false },
    findings: previous?.findings ?? [],
    jobs: [],
  };
  writeTriage(triagePath, triage);

  return {
    triage_path: triagePath,
    work_dir: workDir,
    work_dir_ignored: isIgnored(checkout, relative(checkout.top, workDir) || "."),
    review_repo: { repository: checkout.repository, checkout: checkout.top, ref: checkout.ref, commit_sha: checkout.commitSha },
    codebases,
    skipped_submodules: skipped,
    selected_codebases: selected.map((entry) => entry.key),
    issue_templates: listAt(checkout, checkout.commitSha, ".github/ISSUE_TEMPLATE").map((path) => basename(path)),
    documents: documents.map((document) => ({ name: document.name, sha256: sha256(document.text), source: document.source })),
    missing_documents: missing,
    scan: scanReport,
    confirmed: { review_repo: options.confirm.reviewRepo, codebases: options.confirm.codebases, threat_model: options.confirm.threatModel },
  };
}

export interface Candidate {
  finding_key: string;
  source: PocSource;
  title: string;
  body: string;
  labels: string[] | null;
  html_url: string | null;
  severity: string | null;
  codebase: string | null;
  codebase_source: "assets" | "assets_majority" | "user" | null;
  mapping_questions: MappingQuestion[];
  code_references: PocCodeReference[];
  fence_checks: FenceCheck[];
  quotes_match_commit: boolean | null;
  existing_poc: ExistingPoc[];
  overlaps: Overlap[];
  excluded: boolean;
  details: Record<string, unknown> | null;
}

export interface Gathered {
  triage: TriageFile;
  checkout: Checkout;
  candidates: Candidate[];
}

function codebaseLocations(triage: TriageFile) {
  return triage.codebases.map((entry) => ({ key: entry.key, path: entry.path, commitSha: entry.commit_sha }));
}

function issueCandidate(issue: Issue, triage: TriageFile, checkout: Checkout, existing: ExistingPoc[], includeCovered: boolean): Candidate {
  const keys = triage.codebases.map((entry) => entry.key);
  const parsed: ParsedIssue = parseIssueBody(issue.body);
  const mapping = mapIssue(parsed, keys);
  const findingKey = issueKey(issue.number);
  const recorded = triage.findings.find((finding) => finding.finding_key === findingKey);
  const userMapped = recorded?.codebase_source === "user" && typeof recorded.codebase === "string" && keys.includes(recorded.codebase);
  const codebase = userMapped ? recorded!.codebase : mapping.codebase;
  const fenceChecks = codebase || mapping.keys.length > 0 ? checkFences(checkout, parsed, codebase, codebaseLocations(triage), userMapped) : [];
  const covered = existing.length > 0;
  return {
    finding_key: findingKey,
    source: { kind: "issue", repository: triage.review_repo.repository, number: issue.number },
    title: issue.title,
    body: issue.body,
    labels: issue.labels,
    html_url: issue.htmlUrl,
    severity: null,
    codebase,
    codebase_source: userMapped ? "user" : mapping.codebaseSource,
    mapping_questions: mapping.questions,
    code_references: codebase ? issueReferences(parsed, codebase, keys, userMapped) : [],
    fence_checks: fenceChecks,
    quotes_match_commit: fenceChecks.length === 0 && !codebase ? null : quotesMatch(fenceChecks),
    existing_poc: existing,
    overlaps: [],
    excluded: covered && !includeCovered && recorded?.selected !== true,
    details: null,
  };
}

export interface GatherOptions {
  includeCovered: boolean;
}

export async function gather(triagePath: string, deps: PocDeps, options: GatherOptions): Promise<Gathered> {
  const triage = readTriage(triagePath);
  const checkout = readCheckout(triage.review_repo.checkout);
  if (checkout.repository.toLowerCase() !== triage.review_repo.repository.toLowerCase()) {
    throw new ToolError("checkout_changed", `${checkout.top} is a checkout of ${checkout.repository}, the triage file names ${triage.review_repo.repository}`);
  }
  const { numbers, labels } = triage.inputs.issues;
  const issues = (await readIssues(triage.review_repo.repository, "open", deps.fetch)).filter(
    (issue) => (numbers === null || numbers.includes(issue.number)) && labels.every((label) => issue.labels.includes(label)),
  );
  const pocDirectories = reviewPocDirectories(checkout, triage.review_repo.commit_sha);
  const candidates: Candidate[] = [];
  for (const issue of issues) {
    const existing: ExistingPoc[] = (pocDirectories.get(issue.number) ?? []).map((path) => ({ kind: "review_repo", path }));
    const markers = markerKeys(await readIssueComments(triage.review_repo.repository, issue.number, deps.fetch));
    if (markers.length > 0) existing.push({ kind: "secstant_comment" });
    candidates.push(issueCandidate(issue, triage, checkout, existing, options.includeCovered));
  }
  if (triage.inputs.scans.length > 0) {
    const service = await deps.service();
    const reviewIssues = await readIssues(triage.review_repo.repository, "all", deps.fetch);
    for (const input of triage.inputs.scans) {
      const scan = await service.pocScanFindings(input.scan_id);
      for (const finding of scan.findings) {
        const candidate = scanCandidate(scan, finding);
        candidates.push({
          finding_key: candidate.findingKey,
          source: candidate.source,
          title: candidate.title,
          body: candidate.body,
          labels: null,
          html_url: null,
          severity: candidate.severity,
          codebase: input.codebase,
          codebase_source: "assets",
          mapping_questions: [],
          code_references: candidate.codeReferences,
          fence_checks: [],
          quotes_match_commit: null,
          existing_poc: [],
          overlaps: input.codebase ? overlappingIssues(reviewIssues, input.codebase, finding.code_references.map((reference) => reference.file)) : [],
          excluded: false,
          details: candidate.details,
        });
      }
    }
  }
  return { triage, checkout, candidates };
}

function inJob(triage: TriageFile, finding: TriageFinding): boolean {
  return finding.selected && triage.jobs.some((job) => job.codebase === finding.codebase);
}

function held(triage: TriageFile, codebase: string | null): boolean {
  return codebase !== null && heldCodebases(triage).has(codebase);
}

function started(triage: TriageFile, codebase: string | null): boolean {
  return codebase !== null && triage.jobs.some((job) => job.codebase === codebase && job.poc_job_id !== null);
}

const LOCK_FILE = "start.lock";

export function lockBatch(triagePath: string, holder: string): () => void {
  const workDir = dirname(triagePath);
  if (!workExists(workDir, triagePath)) throw new ToolError("triage_not_found", `${triagePath} does not exist`);
  return workLock(workDir, join(workDir, LOCK_FILE), holder);
}

export function refuseTracked(triagePath: string): void {
  const directory = dirname(triagePath);
  if (!existsSync(directory)) return;
  if (git(directory, ["ls-files", "--error-unmatch", "--", `:(icase)${basename(triagePath)}`]).ok) {
    throw new ToolError("triage_tracked", `${triagePath} is tracked by git. A batch belongs to the user who made it, run secstant poc context to make your own`);
  }
}

function canonical(value: unknown): string {
  return JSON.stringify(value, (_, entry) =>
    entry && typeof entry === "object" && !Array.isArray(entry) ? Object.fromEntries(Object.entries(entry as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b))) : entry,
  );
}

export function allStarted(gathered: Gathered): boolean {
  const { jobs } = gathered.triage;
  const wanted = new Set(selectedFindings(gathered).map(({ finding }) => finding.codebase));
  return jobs.length > 0 && [...wanted].every((codebase) => jobs.some((job) => job.codebase === codebase && job.poc_job_id));
}

function seedQuestions(candidate: Candidate): string[] {
  return [...candidate.mapping_questions.map((question) => question.message), ...majorityQuestion(candidate), ...fenceQuestions(candidate)];
}

export interface Refreshed {
  changed: string[];
  notes: string[];
}

export function refreshExisting(gathered: Gathered): Refreshed {
  const recorded = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
  const refreshed: Refreshed = { changed: [], notes: [] };
  for (const finding of gathered.triage.findings) if (finding.selected && finding.deselected_by) finding.deselected_by = null;
  for (const candidate of gathered.candidates) {
    const finding = recorded.get(candidate.finding_key);
    if (!finding || inJob(gathered.triage, finding) || sameExisting(finding.existing_poc ?? [], candidate.existing_poc)) continue;
    const wasCovered = (finding.existing_poc ?? []).length > 0;
    finding.existing_poc = candidate.existing_poc;
    refreshed.changed.push(candidate.finding_key);
    if (held(gathered.triage, finding.codebase)) {
      finding.regenerate = false;
      continue;
    }
    if (candidate.existing_poc.length === 0) {
      if (finding.regenerate) refreshed.notes.push(`${candidate.finding_key}: its existing PoC is gone, it stays selected as a new PoC`);
      else if (!finding.selected && finding.deselected_by === "existing_poc") {
        refreshed.notes.push(`${candidate.finding_key}: its existing PoC is gone, it is selected as a new candidate`);
        finding.selected = true;
        finding.deselected_by = null;
        if (finding.open_questions.length === 0) finding.open_questions = seedQuestions(candidate);
      }
      finding.regenerate = false;
    } else if (!wasCovered) {
      if (finding.selected) {
        refreshed.notes.push(`${candidate.finding_key}: an existing PoC appeared, it is no longer selected`);
        finding.deselected_by = "existing_poc";
      }
      finding.selected = false;
      finding.regenerate = false;
    }
  }
  if (refreshed.changed.length > 0) gathered.triage.selection = { regenerate_existing_confirmed_by_user: false, list_confirmed_by_user: false };
  return refreshed;
}

export function seedFindings(gathered: Gathered, notes: string[] = []): number {
  let added = 0;
  for (const candidate of gathered.candidates) {
    if (gathered.triage.findings.some((finding) => finding.finding_key === candidate.finding_key)) continue;
    const seeded = emptyFinding(candidate.finding_key, candidate.source);
    seeded.codebase = candidate.codebase;
    seeded.codebase_source = candidate.codebase_source;
    seeded.quotes_match_commit = candidate.quotes_match_commit;
    seeded.existing_poc = candidate.existing_poc;
    seeded.selected = !candidate.excluded && candidate.existing_poc.length === 0;
    if (candidate.existing_poc.length > 0) seeded.deselected_by = "existing_poc";
    seeded.open_questions = candidate.excluded ? [] : seedQuestions(candidate);
    if (seeded.selected && held(gathered.triage, candidate.codebase)) {
      seeded.selected = false;
      notes.push(`${candidate.finding_key}: a new candidate in ${candidate.codebase}, whose PoC job is already sent, it is not selected`);
    }
    gathered.triage.findings.push(seeded);
    added += 1;
  }
  return added;
}

export const MAJORITY_QUESTION = "confirm the codebase default";

function majorityQuestion(candidate: Candidate): string[] {
  return candidate.codebase_source === "assets_majority" ? [`${MAJORITY_QUESTION} ${candidate.codebase}, chosen by the majority of its Assets paths`] : [];
}

export function pinCommits(triagePath: string, commits: Record<string, string>): string[] {
  const triage = readTriage(triagePath);
  if (Object.keys(commits).length === 0) return [];
  for (const key of Object.keys(commits)) {
    if (held(triage, key)) throw new ToolError("batch_started", `a PoC job request of ${key} is sent, its commit cannot change`);
  }
  const checkout = readCheckout(triage.review_repo.checkout);
  const changed: string[] = [];
  for (const [key, sha] of Object.entries(commits)) {
    const codebase = triage.codebases.find((entry) => entry.key === key);
    if (!codebase) throw new ToolError("unknown_codebase", `${key} is not a codebase of this batch, the codebases are ${triage.codebases.map((entry) => entry.key).join(", ")}`);
    if (!COMMIT_SHA.test(sha)) throw new ToolError("invalid_argument", `the commit of ${key} must be a 40-character commit SHA, got ${sha}`);
    if (!hasCommit(checkout, codebase, sha)) throw new ToolError("commit_unavailable", `${codebase.path} does not have commit ${sha}, run: git -C ${codebase.path} fetch`);
    if (codebase.commit_sha === sha) continue;
    codebase.commit_sha = sha;
    changed.push(key);
  }
  if (changed.length > 0) {
    triage.selection.list_confirmed_by_user = false;
    writeTriage(triagePath, triage);
  }
  return changed;
}

export function majorityFindings(gathered: Gathered): TriageFinding[] {
  const active = new Set(gathered.candidates.filter((candidate) => !candidate.excluded).map((candidate) => candidate.finding_key));
  return gathered.triage.findings.filter(
    (finding) => active.has(finding.finding_key) && !held(gathered.triage, finding.codebase) && finding.open_questions.some((question) => String(question).startsWith(MAJORITY_QUESTION)),
  );
}

export function disagreeingFindings(gathered: Gathered): TriageFinding[] {
  const active = new Set(gathered.candidates.filter((candidate) => !candidate.excluded).map((candidate) => candidate.finding_key));
  return gathered.triage.findings.filter((finding) => active.has(finding.finding_key) && !held(gathered.triage, finding.codebase) && labelDisagreement(finding));
}

export function confirmMajorityDefaults(findings: readonly TriageFinding[]): void {
  for (const finding of findings) finding.open_questions = finding.open_questions.filter((question) => !String(question).startsWith(MAJORITY_QUESTION));
}

export type DisagreementChoice = "labels" | "triage" | "drop";

export function resolveDisagreement(finding: TriageFinding, choice: DisagreementChoice): void {
  if (choice === "labels") {
    const labels = finding.label_rating!;
    if (finding.validity === "invalid") finding.validity = "valid";
    finding.impact = labels.impact;
    finding.likelihood = labels.likelihood;
    finding.severity = labels.severity;
  }
  if (choice === "drop" || (choice === "triage" && finding.validity === "invalid")) {
    finding.selected = false;
    finding.deselected_by = "user";
    finding.regenerate = false;
  }
  finding.rating_source = "user";
}

function labelProblems(candidate: Candidate, finding: TriageFinding): string[] {
  if (candidate.source.kind !== "issue" || !finding.selected) return [];
  const labels = candidate.labels ?? [];
  const problems = unknownLevelLabels(labels).map(
    (label) => `the label ${label} names no level of high, medium, low or informational, leave the issue out of the batch with --issues`,
  );
  const ratingLabels = labels.filter(ratingLabel);
  if (finding.label_rating == null && ratingLabels.length > 0) problems.push(`label_rating is null but the issue has the rating labels ${ratingLabels.join(", ")}, record label_rating from them`);
  if (wellFormedLabelRating(finding)) problems.push(...labelRatingProblems(labels, finding.label_rating!));
  return problems.map((problem) => `${candidate.finding_key}: ${problem}`);
}

export function labelDisagreement(finding: TriageFinding): boolean {
  const labels = finding.label_rating;
  if (finding.source.kind !== "issue" || !finding.selected || !labels || !wellFormedLabelRating(finding) || finding.rating_source === "user" || finding.validity === null) return false;
  return finding.validity === "invalid" || finding.impact !== labels.impact || finding.likelihood !== labels.likelihood || finding.severity !== labels.severity;
}

function fenceQuestions(candidate: Candidate): string[] {
  return candidate.fence_checks
    .filter((check) => !check.found || check.missingLines.length > 0)
    .map((check) => (check.found ? `the fence ${check.path} quotes lines absent from ${check.codebase} at the pinned commit` : `${check.path} does not exist in ${check.codebase} at the pinned commit`));
}

function sameExisting(a: readonly ExistingPoc[], b: readonly ExistingPoc[]): boolean {
  const label = (entry: ExistingPoc) => `${entry.kind}:${entry.path ?? ""}`;
  const left = a.map(label).sort();
  const right = b.map(label).sort();
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

export interface Problems {
  blocking: string[];
  selection: string[];
}

export const OVERLAP_DECISIONS = ["attach", "new_issue", "drop"] as const;

export function includeCovered(gathered: Gathered, minSeverity: Severity): string[] {
  const recorded = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
  const included: string[] = [];
  for (const candidate of coveredFindings(gathered)) {
    const finding = recorded.get(candidate.finding_key);
    if (!finding || held(gathered.triage, finding.codebase) || typeof finding.severity !== "string" || severityRank(finding.severity) < severityRank(minSeverity)) continue;
    if (!finding.selected || !finding.regenerate) gathered.triage.selection.list_confirmed_by_user = false;
    finding.selected = true;
    finding.deselected_by = null;
    finding.regenerate = true;
    included.push(candidate.finding_key);
  }
  return included;
}

export function triageProblems(gathered: Gathered, options: { minSeverity: Severity }): Problems {
  const { triage, candidates } = gathered;
  const selection = staticProblems(triage).filter((problem) => problem.startsWith("the user has not"));
  const blocking = staticProblems(triage).filter((problem) => !problem.startsWith("the user has not"));
  const recorded = new Map(triage.findings.map((finding) => [finding.finding_key, finding]));
  const byKey = new Map(candidates.map((candidate) => [candidate.finding_key, candidate]));
  const codebaseKeys = new Set(triage.codebases.map((entry) => entry.key));

  for (const candidate of candidates) {
    const finding = recorded.get(candidate.finding_key);
    const codebase = finding?.codebase ?? candidate.codebase;
    if (candidate.excluded || started(triage, codebase) || (held(triage, codebase) && !finding?.selected)) continue;
    if (!finding) {
      blocking.push(`${candidate.finding_key}: not triaged`);
      continue;
    }
    if (!sameExisting(finding.existing_poc ?? [], candidate.existing_poc)) {
      blocking.push(`${candidate.finding_key}: existing_poc does not match the checkout and the issue comments`);
    }
    if (!isRated(finding)) blocking.push(...ratingProblems(finding));
    blocking.push(...labelProblems(candidate, finding));
    if (labelDisagreement(finding)) {
      const differs = finding.validity === "invalid" ? "finds the issue invalid" : "rates the issue differently from its labels";
      blocking.push(`${candidate.finding_key}: the triage ${differs} and rating_source is not user, the user decides between the labels, the triage rating and a drop`);
    }
    if (finding.open_questions.length > 0) blocking.push(`${candidate.finding_key}: ${finding.open_questions.length} open question${finding.open_questions.length === 1 ? "" : "s"}`);
    const undecided = finding.overlaps.filter((overlap) => !OVERLAP_DECISIONS.includes(overlap?.decision as (typeof OVERLAP_DECISIONS)[number]));
    if (undecided.length > 0) blocking.push(`${candidate.finding_key}: ${undecided.length} undecided overlap${undecided.length === 1 ? "" : "s"}`);
    if (finding.overlaps.filter((overlap) => overlap?.decision === "attach").length > 1) blocking.push(`${candidate.finding_key}: more than one overlap is attach`);
    if (finding.overlaps.some((overlap) => overlap?.decision === "attach" && !(Number.isInteger(overlap.issue) && (overlap.issue as number) > 0))) {
      blocking.push(`${candidate.finding_key}: an attach overlap names no issue number`);
    }
    if (finding.selected && finding.validity === "invalid") {
      blocking.push(`${candidate.finding_key}: selected but validity is invalid, set validity valid when the user keeps the labels, or selected false to drop it`);
    }
    if (finding.selected && finding.overlaps.some((overlap) => overlap?.decision === "drop")) blocking.push(`${candidate.finding_key}: an overlap decision is drop but the finding is selected`);
    if (finding.selected) {
      const decided = new Set(finding.overlaps.filter((overlap) => OVERLAP_DECISIONS.includes(overlap?.decision as (typeof OVERLAP_DECISIONS)[number])).map((overlap) => overlap.issue));
      for (const overlap of candidate.overlaps) {
        if (!decided.has(overlap.issue)) {
          blocking.push(`${candidate.finding_key}: issue #${overlap.issue} "${overlap.title}" overlaps it on ${overlap.files.join(", ")} and the triage file records no decision for it`);
        }
      }
    }
    const covered = candidate.existing_poc.length > 0;
    if (finding.regenerate !== (finding.selected && covered)) {
      blocking.push(
        covered
          ? `${candidate.finding_key}: regenerate must be ${String(finding.selected)}, as the finding has an existing PoC and selected is ${String(finding.selected)}`
          : `${candidate.finding_key}: regenerate is true but the finding has no existing PoC`,
      );
    }
    if (candidate.quotes_match_commit === false && finding.quotes_match_commit !== false) {
      blocking.push(`${candidate.finding_key}: a fence quotes code absent at the pinned commit but quotes_match_commit is ${String(finding.quotes_match_commit)}`);
    }
    if (!finding.selected) continue;

    if (finding.codebase === null || !codebaseKeys.has(finding.codebase)) {
      blocking.push(`${candidate.finding_key}: codebase is not a confirmed codebase`);
    } else if (finding.codebase_source !== "user") {
      if (candidate.mapping_questions.length > 0) {
        blocking.push(`${candidate.finding_key}: ${candidate.mapping_questions.map((question) => question.message).join(", ")}, so codebase_source must be user`);
      } else if (finding.codebase !== candidate.codebase || finding.codebase_source !== candidate.codebase_source) {
        blocking.push(`${candidate.finding_key}: codebase ${finding.codebase} (${finding.codebase_source}) differs from the Assets mapping ${candidate.codebase} (${candidate.codebase_source})`);
      }
    }
    if (!candidate.code_references.some((reference) => reference.in_target)) {
      blocking.push(`${candidate.finding_key}: no_target_reference, no code reference lies in codebase ${finding.codebase ?? "none"}`);
    } else if (!held(triage, finding.codebase)) {
      const problem = languageProblem(candidate.finding_key, candidate.code_references);
      if (problem) blocking.push(problem);
    }
    if (typeof finding.severity === "string" && severityRank(finding.severity) >= 0 && severityRank(finding.severity) < severityRank(options.minSeverity)) {
      blocking.push(`${candidate.finding_key}: selected with severity ${finding.severity}, below the minimum ${options.minSeverity}`);
    }
  }
  for (const finding of triage.findings) {
    if (finding.selected && !byKey.has(finding.finding_key) && !started(triage, finding.codebase)) {
      blocking.push(`${finding.finding_key}: selected but not a candidate of the inputs, the issue may be closed or filtered out`);
    }
  }
  blocking.push(...requestConflicts(triage).map((conflict) => conflict.text));
  return { blocking, selection };
}

const LANGUAGE_UNCLEAR = "poc_language_unclear";
const LANGUAGE_NAMES: Record<PocLanguage, string> = { rust: "Rust", go: "Go", typescript: "TypeScript", python: "Python", solidity: "Solidity" };

export function languageProblem(findingKey: string, references: readonly PocCodeReference[]): string | null {
  const language = findingLanguage(references);
  if (language !== null && language !== "both") return null;
  const inTarget = references.filter((reference) => reference.in_target);
  const files = [...new Set(inTarget.map((reference) => reference.file))].join(", ");
  const hasRust = inTarget.some((reference) => reference.file.endsWith(".rs"));
  const hasGo = inTarget.some((reference) => reference.file.endsWith(".go"));
  let found: string;
  if (language === "both" && hasRust && hasGo) {
    found = "both .rs and .go files";
  } else if (language === null) {
    found = "no .rs, .go, .ts, .tsx, .mts, .cts, .py or .sol file";
  } else {
    const product = inTarget.some((reference) => !isTestReference(reference.file) && newLanguages([reference.file]).size > 0);
    const kept = product ? inTarget.filter((reference) => !isTestReference(reference.file)) : inTarget;
    const names = [...newLanguages(kept.map((reference) => reference.file))].map((entry) => LANGUAGE_NAMES[entry]).sort();
    found = `${product ? "product code" : "test files"} in ${names.join(" and ")}`;
  }
  return `${findingKey}: ${LANGUAGE_UNCLEAR}, its code references in the codebase name ${found} (${files}). An issue can name files of one language in its Assets. Otherwise set selected false`;
}

export function notReadyCode(problems: readonly string[]): string {
  return problems.some((problem) => problem.includes(`: ${LANGUAGE_UNCLEAR}, `)) ? LANGUAGE_UNCLEAR : "triage_incomplete";
}

export function selectedFindings(gathered: Gathered): { finding: TriageFinding; candidate: Candidate }[] {
  const byKey = new Map(gathered.candidates.map((candidate) => [candidate.finding_key, candidate]));
  return gathered.triage.findings
    .filter((finding) => finding.selected && byKey.has(finding.finding_key))
    .map((finding) => ({ finding, candidate: byKey.get(finding.finding_key)! }));
}

export function coveredFindings(gathered: Gathered): Candidate[] {
  return gathered.candidates.filter((candidate) => candidate.existing_poc.length > 0);
}

function threatModelDocuments(triagePath: string, triage: TriageFile): { name: string; text: string }[] {
  const workDir = dirname(triagePath);
  return triage.threat_model.documents.map((document) => {
    if (!/^[A-Za-z0-9._-]+$/.test(document.name)) throw new ToolError("triage_invalid", `threat-model document name ${document.name} is not a plain file name`);
    const path = join(workDir, THREAT_MODEL_DIR, document.name);
    if (!workExists(workDir, path)) throw new ToolError("threat_model_missing", `${path} is missing, run: secstant poc context`);
    const text = workRead(workDir, path);
    if (sha256(text) !== document.sha256) {
      throw new ToolError("threat_model_changed", `${path} changed after the user confirmed the threat model, run secstant poc context again`);
    }
    return { name: document.name, text };
  });
}

export interface PlannedJob {
  codebase: string;
  request: PocJobRequest;
  idempotency_key: string;
  poc_job_id: string | null;
  confirmed_list_sha256: string;
}

export function selectionList(gathered: Gathered) {
  const commits = new Map(gathered.triage.codebases.map((codebase) => [codebase.key, codebase.commit_sha]));
  const started = new Set(gathered.triage.jobs.filter((job) => job.poc_job_id !== null).map((job) => job.codebase));
  return selectedFindings(gathered)
    .filter(({ finding }) => !started.has(finding.codebase!))
    .map(({ finding, candidate }) => ({
      finding_key: finding.finding_key,
      codebase: finding.codebase!,
      commit_sha: commits.get(finding.codebase!)!,
      severity: finding.severity!,
      regenerate: finding.regenerate,
      rating: finding.rating_source === "user" ? { impact: finding.impact, likelihood: finding.likelihood, severity: finding.severity } : null,
      title: candidate.title,
    }))
    .sort((a, b) => a.finding_key.localeCompare(b.finding_key));
}

export function listHash(list: ReturnType<typeof selectionList>, minSeverity: Severity): string {
  return sha256(JSON.stringify({ min_severity: minSeverity, findings: list.map(({ finding_key, codebase, commit_sha, severity, regenerate, rating }) => [finding_key, codebase, commit_sha, severity, regenerate, rating]) }));
}


interface PrivateTarget {
  owner: string;
  name: string;
  state: "readable" | "missing" | "cannot_read" | "rejected";
}

async function probeTarget(cloneUrl: string, token: string | null, fetchFn: typeof fetch): Promise<{ token: null } | { token: string; target: PrivateTarget } | { target: PrivateTarget }> {
  const repository = parseRepository(cloneUrl);
  const identity = { owner: repository.owner, name: repository.name };
  try {
    await readAdvertisement(repository, undefined, fetchFn);
    return { token: null };
  } catch (error) {
    if (!(error instanceof ToolError) || error.code !== "repository_not_found") throw error;
  }
  if (!token) return { target: { ...identity, state: "missing" } };
  try {
    await readAdvertisement(repository, token, fetchFn);
  } catch (error) {
    if (error instanceof ToolError && error.code === "github_token_rejected") return { target: { ...identity, state: error.status === 401 ? "rejected" : "cannot_read" } };
    throw error;
  }
  return { token, target: { ...identity, state: "readable" } };
}

function blockedError(privateTargets: readonly PrivateTarget[]): ToolError {
  const names = (states: readonly PrivateTarget["state"][]) => privateTargets.filter((target) => states.includes(target.state)).map((target) => `${target.owner}/${target.name}`);
  const rejected = privateTargets.some((target) => target.state === "rejected");
  const cannotRead = names(["cannot_read"]);
  const all = names(["readable", "missing", "cannot_read", "rejected"]);
  const lead = rejected
    ? "GitHub rejected the token as expired or revoked"
    : cannotRead.length > 0
      ? `the GitHub token cannot read ${cannotRead.join(", ")}`
      : `${all.join(", ")} ${all.length === 1 ? "is" : "are"} not public`;
  const refused = cannotRead.length > 0 && !rejected;
  return new ToolError("repository_not_accessible", `${lead}. ${targetAccessHint(privateTargets, refused ? { notes: COLLABORATOR_NOTES, classic: true, scope: "this batch" } : { scope: "this batch" })}`);
}

export async function checkTargets(targets: readonly { key: string; cloneUrl: string }[], token: string | null, fetchFn: typeof fetch): Promise<Map<string, string | null>> {
  const access = new Map<string, string | null>();
  const privateTargets: PrivateTarget[] = [];
  for (const target of targets) {
    const probed = await probeTarget(target.cloneUrl, token, fetchFn);
    if ("target" in probed) privateTargets.push(probed.target);
    if (!("target" in probed)) access.set(target.key, null);
    else if (probed.target.state === "readable" && "token" in probed) access.set(target.key, probed.token);
  }
  if (privateTargets.some((target) => target.state !== "readable")) throw blockedError(privateTargets);
  return access;
}

export async function targetAccess(cloneUrl: string, token: string | null, fetchFn: typeof fetch): Promise<string | null> {
  const access = await checkTargets([{ key: "target", cloneUrl }], token, fetchFn);
  return access.get("target") ?? null;
}

function asRustPatchV1(request: PocJobRequest): PocJobRequest {
  return { ...request, format: "rust-patch-v1", findings: request.findings.map(({ language: _language, ...finding }) => finding) };
}

export function withLanguage({ finding_key, ...rest }: PocFindingRequest): PocFindingRequest {
  const language = findingLanguage(rest.code_references);
  return { finding_key, ...(language !== null && language !== "both" ? { language } : {}), ...rest };
}

export async function planJobs(
  triagePath: string,
  gathered: Gathered,
  options: { minSeverity: Severity; targetToken: string | null; fetch: typeof fetch; description?: string },
): Promise<PlannedJob[]> {
  const { triage } = gathered;
  const documents = threatModelDocuments(triagePath, triage);
  const groups = new Map<string, PocFindingRequest[]>();
  for (const { finding, candidate } of selectedFindings(gathered)) {
    const codebase = finding.codebase!;
    const references = candidate.source.kind === "issue" ? issueReferences(parseIssueBody(candidate.body), codebase, triage.codebases.map((entry) => entry.key), finding.codebase_source === "user") : candidate.code_references;
    const request: PocFindingRequest = {
      finding_key: finding.finding_key,
      source: candidate.source,
      title: candidate.title,
      body: candidate.body,
      code_references: references,
      details: candidate.details,
      triage: triageOf(finding),
    };
    groups.set(codebase, [...(groups.get(codebase) ?? []), request]);
  }
  const batch = basename(dirname(triagePath));
  const planned: PlannedJob[] = [];
  for (const job of triage.jobs) {
    if (!job.poc_job_id && !groups.has(job.codebase)) {
      throw new ToolError("request_changed", `the PoC job request of ${job.codebase} is pending but no finding of ${job.codebase} is selected, check secstant poc list for a job it may have started and run secstant poc start --abandon ${job.codebase}`);
    }
  }
  const unclear = [...groups]
    .filter(([key]) => !held(triage, key))
    .flatMap(([, findings]) => findings.flatMap((finding) => languageProblem(finding.finding_key, finding.code_references) ?? []));
  if (unclear.length > 0) throw new ToolError(LANGUAGE_UNCLEAR, `nothing was started:\n- ${unclear.join("\n- ")}`, null, { problems: unclear });
  const confirmed = listHash(selectionList(gathered), options.minSeverity);
  const access = await checkTargets(
    [...groups.keys()]
      .filter((key) => !triage.jobs.find((entry) => entry.codebase === key)?.poc_job_id)
      .map((key) => ({ key, cloneUrl: triage.codebases.find((entry) => entry.key === key)!.clone_url })),
    options.targetToken,
    options.fetch,
  );
  for (const [key, group] of groups) {
    const codebase = triage.codebases.find((entry) => entry.key === key)!;
    const job = triage.jobs.find((entry) => entry.codebase === key);
    const format = job?.request.format ?? "patch-v2";
    const findings = format === "patch-v2" ? group.map(withLanguage) : group;
    const token = access.get(key) ?? null;
    const request: PocJobRequest = {
      format,
      target: {
        label: key,
        repository: { clone_url: codebase.clone_url },
        commit_sha: codebase.commit_sha,
        access: { token },
      },
      threat_model: {
        source: { repository: triage.review_repo.repository, commit_sha: triage.review_repo.commit_sha },
        documents,
      },
      triage: { origin: "client", min_severity: options.minSeverity },
      findings,
      description: options.description ?? `PoC batch ${batch} for ${key}`,
    };
    if (job && !job.poc_job_id) {
      const fresh = { ...request, target: { ...request.target, access: { token: null } } };
      if (canonical(fresh) !== canonical(job.request)) {
        throw new ToolError(
          "request_changed",
          `the pending PoC job request of ${job.codebase} no longer matches the triage file and its inputs, nothing was sent. Restore them to match the stored request, or check secstant poc list for a job it may have started and run secstant poc start --abandon ${job.codebase}`,
        );
      }
    }
    planned.push({ codebase: key, idempotency_key: job?.idempotency_key ?? newIdempotencyKey(), poc_job_id: job?.poc_job_id ?? null, request, confirmed_list_sha256: confirmed });
  }
  return planned;
}

export interface SubmittedJob {
  codebase: string;
  poc_job_id: string;
  finding_count: number;
  instances: number | null;
  replayed: boolean;
  submitted: boolean;
  resent: boolean;
}

export async function submitJobs(triagePath: string, planned: readonly PlannedJob[], service: ServiceClient): Promise<SubmittedJob[]> {
  const triage = readTriage(triagePath);
  const resent = new Set(triage.jobs.filter((entry) => !entry.poc_job_id).map((entry) => entry.codebase));
  const results: SubmittedJob[] = [];
  const languageRefusals: { codebase: string; findings: string[]; languages: string[]; status: number }[] = [];
  for (const plannedJob of planned) {
    let job = plannedJob;
    if (job.poc_job_id) {
      results.push({ codebase: job.codebase, poc_job_id: job.poc_job_id, finding_count: job.request.findings.length, instances: null, replayed: false, submitted: false, resent: false });
      continue;
    }
    const stored = triage.jobs.find((entry) => entry.codebase === job.codebase);
    if (!stored) {
      const request = { ...job.request, target: { ...job.request.target, access: { token: null } } };
      triage.jobs.push({ codebase: job.codebase, poc_job_id: null, idempotency_key: job.idempotency_key, request, confirmed_list_sha256: job.confirmed_list_sha256 });
      writeTriage(triagePath, triage);
    } else if (stored.confirmed_list_sha256 !== job.confirmed_list_sha256) {
      stored.confirmed_list_sha256 = job.confirmed_list_sha256;
      writeTriage(triagePath, triage);
    }
    let accepted: PocJobAccepted;
    try {
      accepted = await service.createPocJob(job.request, job.idempotency_key).catch((error: unknown) => {
        if (!refusedFormat(job.request, error) || job.request.findings.some((finding) => finding.language !== "rust")) throw error;
        job = { ...job, request: asRustPatchV1(job.request) };
        const entry = triage.jobs.find((candidate) => candidate.codebase === job.codebase)!;
        const first = entry.request;
        entry.request = asRustPatchV1(first);
        writeTriage(triagePath, triage);
        return service.createPocJob(job.request, job.idempotency_key).catch((failure: unknown) => {
          if (conflicted(failure)) {
            entry.request = first;
            writeTriage(triagePath, triage);
          }
          throw failure;
        });
      });
    } catch (error) {
      const notes: string[] = [];
      const fields: Record<string, unknown> = {};
      const wrongFormat = refusedFormat(job.request, error);
      const wrongLanguage = refusedLanguage(job.request, error);
      const unsupported = wrongFormat || wrongLanguage;
      const undecided = unsupported && resent.has(job.codebase);
      if (!undecided && (resent.has(job.codebase) ? refusedOnResend(error) : refused(error))) {
        triage.jobs = triage.jobs.filter((entry) => entry.codebase !== job.codebase || entry.poc_job_id !== null);
        writeTriage(triagePath, triage);
      } else if (conflicted(error)) {
        notes.push(
          `the service holds another request under the idempotency key ${job.idempotency_key} of ${job.codebase}, a job may exist for it. Check secstant poc list --repository ${repositoryName(job.request)} before you start the codebase again, or give it up with secstant poc start --abandon ${job.codebase}`,
        );
      } else if (!undecided) {
        const status = error instanceof SecstantApiError ? `got status ${error.status}` : "failed";
        notes.push(
          `the request of ${job.codebase} under the idempotency key ${job.idempotency_key} ${status} and stays pending, poc start sends it again with the same key. To give it up, check secstant poc list --repository ${repositoryName(job.request)} for a job that may already exist, then run secstant poc start --abandon ${job.codebase}`,
        );
      }
      const newFindings = job.request.findings.filter((finding) => finding.language !== "rust" && finding.language !== "go");
      if (wrongLanguage && !undecided && newFindings.length > 0) {
        languageRefusals.push({
          codebase: job.codebase,
          findings: newFindings.map((finding) => finding.finding_key),
          languages: [...new Set(newFindings.map((finding) => LANGUAGE_NAMES[finding.language!]))],
          status: (error as SecstantApiError).status,
        });
        continue;
      }
      const done = results.filter((result) => result.submitted);
      if (done.length > 0) {
        notes.push(`already started: ${done.map((result) => `${result.codebase} as ${result.poc_job_id}`).join(", ")}, run poc start again to retry the rest`);
        fields.started = done.map((result) => ({ codebase: result.codebase, poc_job_id: result.poc_job_id }));
      }
      if (wrongFormat) {
        const others = job.request.findings.filter((finding) => finding.language !== "rust");
        const languages = [...new Set(others.map((finding) => LANGUAGE_NAMES[finding.language!]))].join(" and ");
        const outcome = undecided
          ? `An earlier send may have started a job, so the request stays pending under the idempotency key ${job.idempotency_key}`
          : `No job was started for ${job.codebase} and nothing was charged`;
        const advice = undecided
          ? `Try again after the service is updated. To give the request up, check secstant poc list --repository ${repositoryName(job.request)} for its job, then run secstant poc start --abandon ${job.codebase}`
          : `Try again after the service is updated, or set selected false for the ${languages} findings to start the Rust findings`;
        throw new ToolError(
          "poc_format_unsupported",
          [
            `the service does not accept ${languages} findings yet, it refused the request of ${job.codebase} with the ${languages} findings ${others.map((finding) => finding.finding_key).join(", ")}. ${outcome}`,
            advice,
            ...notes,
          ].join(". "),
          (error as SecstantApiError).status,
          fields,
        );
      }
      if (wrongLanguage) {
        const newFindings = job.request.findings.filter((finding) => finding.language !== "rust" && finding.language !== "go");
        const others = newFindings.length > 0 ? newFindings : job.request.findings;
        const languages = [...new Set(others.map((finding) => LANGUAGE_NAMES[finding.language ?? "rust"]))].join(" and ");
        const outcome = undecided
          ? `An earlier send may have started a job, so the request stays pending under the idempotency key ${job.idempotency_key}`
          : `No job was started for ${job.codebase} and nothing was charged`;
        const advice = undecided
          ? `Try again after the service is updated. To give the request up, check secstant poc list --repository ${repositoryName(job.request)} for its job, then run secstant poc start --abandon ${job.codebase}`
          : `Try again after the service is updated, or set selected false for the ${languages} findings`;
        throw new ToolError(
          "poc_language_unsupported",
          [
            `the service does not accept ${languages} findings yet, it refused the request of ${job.codebase} with the ${languages} findings ${others.map((finding) => finding.finding_key).join(", ")}. ${outcome}`,
            advice,
            ...notes,
          ].join(". "),
          (error as SecstantApiError).status,
          fields,
        );
      }
      if (notes.length === 0) throw error;
      throw annotated(error, notes.join(". "), fields);
    }
    if (!POC_JOB_ID.test(accepted.id)) {
      throw new ToolError("invalid_response", `the service answered the request of ${job.codebase} with the PoC job ID ${JSON.stringify(accepted.id)}, which is not a PoC job ID. The request stays pending under the idempotency key ${job.idempotency_key}`);
    }
    const entry = triage.jobs.find((candidate) => candidate.codebase === job.codebase)!;
    entry.poc_job_id = accepted.id;
    writeTriage(triagePath, triage);
    results.push({
      codebase: job.codebase,
      poc_job_id: accepted.id,
      finding_count: accepted.finding_count,
      instances: accepted.instances,
      replayed: accepted.replayed,
      submitted: true,
      resent: resent.has(job.codebase),
    });
  }
  if (languageRefusals.length > 0) {
    const done = results.filter((result) => result.submitted);
    const notes: string[] = [];
    const fields: Record<string, unknown> = {};
    if (done.length > 0) {
      notes.push(`already started: ${done.map((result) => `${result.codebase} as ${result.poc_job_id}`).join(", ")}, run poc start again to retry the rest`);
      fields.started = done.map((result) => ({ codebase: result.codebase, poc_job_id: result.poc_job_id }));
    }
    const allLanguages = [...new Set(languageRefusals.flatMap((refusal) => refusal.languages))].join(" and ");
    const refused = languageRefusals
      .map((refusal) => `the request of ${refusal.codebase} with the ${refusal.languages.join(" and ")} findings ${refusal.findings.join(", ")}`)
      .join(" and ");
    const names = languageRefusals.map((refusal) => refusal.codebase).join(", ");
    throw new ToolError(
      "poc_language_unsupported",
      [
        `the service does not accept ${allLanguages} findings yet, it refused ${refused}. No job was started for ${names} and nothing was charged`,
        `Try again after the service is updated, or set selected false for the ${allLanguages} findings`,
        ...notes,
      ].join(". "),
      languageRefusals[0].status,
      fields,
    );
  }
  return results;
}

function repositoryName(request: PocJobRequest): string {
  return request.target.repository.clone_url.replace(/^https:\/\/github\.com\//, "").replace(/\.git$/, "");
}

export function pendingRequestNotes(triage: TriageFile): string[] {
  return triage.jobs
    .filter((job) => !job.poc_job_id)
    .map((job) => `${job.codebase}: its PoC job request is pending with ${job.request.findings.map((finding) => finding.finding_key).join(", ")}, poc start resends it unchanged whatever the inputs say`);
}

export function abandonPending(triagePath: string, codebase: string): { codebase: string; idempotency_key: string; repository: string } {
  const triage = readTriage(triagePath);
  const entry = triage.jobs.find((job) => job.codebase === codebase);
  if (!entry) throw new ToolError("unknown_codebase", `${codebase} has no job entry, the entries are ${triage.jobs.map((job) => job.codebase).join(", ") || "none"}`);
  if (entry.poc_job_id) throw new ToolError("batch_started", `${codebase} has PoC job ${entry.poc_job_id}, its entry stays`);
  return { codebase, idempotency_key: entry.idempotency_key, repository: repositoryName(entry.request) };
}

export function removePending(triagePath: string, codebase: string, idempotencyKey: string): void {
  const triage = readTriage(triagePath);
  const before = triage.jobs.length;
  triage.jobs = triage.jobs.filter((job) => job.codebase !== codebase || job.poc_job_id !== null || job.idempotency_key !== idempotencyKey);
  if (triage.jobs.length === before) throw new ToolError("triage_changed", `the pending entry of ${codebase} changed while you confirmed, nothing was removed`);
  triage.selection = { regenerate_existing_confirmed_by_user: false, list_confirmed_by_user: false };
  writeTriage(triagePath, triage);
}

function refusedFormat(request: PocJobRequest, error: unknown): boolean {
  if (request.format !== "patch-v2" || !(error instanceof SecstantApiError) || error.status !== 400 || error.code !== "invalid_request") return false;
  return (error.body as { error?: { details?: { field?: unknown } } } | null)?.error?.details?.field === "format";
}

function refusedLanguage(request: PocJobRequest, error: unknown): boolean {
  if (request.format !== "patch-v2" || !(error instanceof SecstantApiError) || error.status !== 400 || error.code !== "invalid_request") return false;
  const field = (error.body as { error?: { details?: { field?: unknown } } } | null)?.error?.details?.field;
  return typeof field === "string" && field.endsWith(".language");
}

function conflicted(error: unknown): boolean {
  return error instanceof SecstantApiError && error.status === 409 && error.code === "idempotency_conflict";
}

function refusedOnResend(error: unknown): boolean {
  return error instanceof SecstantApiError && [400, 413, 422].includes(error.status);
}

function refused(error: unknown): boolean {
  return error instanceof SecstantApiError && error.status >= 400 && error.status < 500 && ![408, 409, 429].includes(error.status);
}

export function minimumSeverity(value: string | undefined, triage: TriageFile): Severity {
  const chosen = value ?? triage.min_severity;
  if (!SEVERITIES.includes(chosen as Severity)) throw new ToolError("invalid_argument", `the minimum severity must be one of ${SEVERITIES.join(", ")}`);
  return chosen as Severity;
}

export function findWorkDirOfJob(start: string, jobId: string): string | null {
  let checkout: Checkout;
  try {
    checkout = readCheckout(start);
  } catch {
    return null;
  }
  const root = join(checkout.top, WORK_ROOT);
  if (!existsSync(root)) return null;
  for (const name of readdirSync(root).sort().reverse()) {
    const path = join(root, name, TRIAGE_FILE);
    if (!existsSync(path)) continue;
    try {
      if (readTriage(path).jobs.some((job) => job.poc_job_id === jobId)) return join(root, name);
    } catch {
      continue;
    }
  }
  return null;
}

export interface FetchedFinding {
  finding_key: string;
  status: string;
  directory: string | null;
  files: string[];
  skipped: string | null;
  environment_note?: string;
}

export async function fetchJobFiles(service: ServiceClient, jobId: string, workDir: string): Promise<{ job: PocJob; findings: FetchedFinding[] }> {
  const job = await service.getPocJob(jobId);
  const findings: FetchedFinding[] = [];
  for (const entry of job.findings) {
    if (!FINDING_KEY.test(entry.finding_key)) throw new ToolError("invalid_response", `the service returned the finding key ${JSON.stringify(entry.finding_key)}, which is not a valid key`);
    if (entry.files.length === 0) {
      findings.push({ finding_key: entry.finding_key, status: entry.status, directory: null, files: [], skipped: "no files" });
      continue;
    }
    let result;
    try {
      result = await service.getPocFinding(jobId, entry.finding_key);
    } catch (error) {
      if (error instanceof SecstantApiError && error.code === "finding_not_ready") {
        findings.push({ finding_key: entry.finding_key, status: entry.status, directory: null, files: [], skipped: "not ready" });
        continue;
      }
      throw error;
    }
    const directory = join(workDir, "pocs", entry.finding_key);
    const verified = result.files.map((file) => {
      if (!POC_FILE_NAMES.has(file.name)) throw new ToolError("invalid_response", `the service returned the file name ${JSON.stringify(file.name)} for ${entry.finding_key}, which is not a PoC file name`);
      const bytes = Buffer.byteLength(file.text, "utf-8");
      if (sha256(file.text) !== file.sha256 || bytes !== file.bytes) {
        throw new ToolError("file_mismatch", `${entry.finding_key}/${file.name} does not match its sha256 or size, nothing was written for it`);
      }
      return file;
    });
    for (const file of verified) workWrite(workDir, join(directory, file.name), file.text);
    const rawNote = result.poc && typeof result.poc.environment_note === "string" ? result.poc.environment_note : undefined;
    const cleanedNote = rawNote === undefined ? undefined : cleanEnvironmentNote(rawNote);
    const note = cleanedNote === "" ? undefined : cleanedNote;
    findings.push({
      finding_key: entry.finding_key,
      status: result.status,
      directory,
      files: verified.map((file) => file.name),
      skipped: null,
      ...(note === undefined ? {} : { environment_note: note }),
    });
  }
  return { job, findings };
}
