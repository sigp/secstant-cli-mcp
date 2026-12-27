import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { ToolError } from "../kernel/errors";
import { SecstantApiError } from "../kernel/http";
import { POC_JOB_STATUSES_DONE, type PocFindingResult, type PocLanguage, type PocJob, type ServiceClient, type PocScanFindings } from "./api";
import { githubRateLimited } from "./github";
import { POC_FILE_NAMES, cleanEnvironmentNote } from "./poc";
import { invalidateGhToken, refusedMessage, resolveReviewToken, reviewTokenMissingMessage } from "./github-token";
import { FINDING_KEY, axisLabel, githubPages, levelWord, overlappingIssues, parseIssueBody, readIssueComments, readIssues, repoPath, splitKey, type Issue, type IssueComment, type Overlap } from "./poc-sources";
import { readTriage, requestConflicts, writeTriage, type TriageCodebase, type TriageFile, type TriageFinding } from "./poc-triage";
import { git, listAt, readAt, readCheckout, readSourceAt, type Checkout } from "./review-repo";
import { workExists, workList, workMkdir, workRead, workRemove, workWrite } from "./work-files";

export const COMMENT_LIMIT = 65_536;
export const DRAFTS_DIR = "drafts";
export const POSTED_FILE = "issues-posted.json";
export const TEMPLATE_DIR = ".github/ISSUE_TEMPLATE";

const GITHUB_API = "https://api.github.com";
const USER_AGENT = "secstant-cli";
const POST_TIMEOUT_MS = 30_000;
const MANIFEST = "draft.json";
const BODY_FILE = "issue.md";
const ALLOWED_HEADINGS = ["Assets", "Description", "Recommendation", "Resolution"];
const FILLED_HEADINGS = ["Assets", "Description", "Recommendation"];
const LINE_REF = /\b[\w./-]+\.(?:rs|go|sol|py|ts|toml|yaml|yml|md):\d+/g;
const INTERNAL_PATH = /(?<![\w./-])(?:docs|pocs)\/[\w./-]*/g;
const INTERNAL_ID = /\b(?:(?:issue|scan)-\d+|fnd_\d+|(?:scan|poc)_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|F-\d{3,})\b/g;
const COMMAND_FENCES = new Set(["diff", "patch", "sh", "bash", "shell", "console", "zsh", "fish", "powershell", "ps1", "cmd", "bat"]);
const PLACEHOLDER = /^(?:address the behaviou?r described above\b.*|(?:tbd|todo|placeholder|none|n\/a|fix (?:this|the) (?:issue|bug))\.?|\[.*\])$/is;
const FENCE_LANGUAGES: Record<string, string> = { ".rs": "rust", ".toml": "toml", ".go": "go", ".sol": "solidity", ".py": "python", ".ts": "typescript" };

export type DraftKind = "comment" | "new_issue";
export type DraftStatus = "ready" | "too_large" | "already_posted" | "posted";

export interface PocIssueDeps {
  fetch: typeof fetch;
  service: () => Promise<ServiceClient>;
}

export interface TooLarge {
  file: string;
  path: string;
  characters: number;
}

export interface DraftManifest {
  version: 1;
  finding_key: string;
  kind: DraftKind;
  repository: string;
  issue: number | null;
  title: string | null;
  labels: string[] | null;
  template: string | null;
  codebase: string;
  marker: string;
  body_file: string | null;
  comment_files: string[];
  rendered_sha256: string;
  too_large: TooLarge[];
  problems: string[];
}

export interface Draft {
  finding_key: string;
  kind: DraftKind;
  status: DraftStatus;
  repository: string;
  issue: number | null;
  title: string | null;
  labels: string[] | null;
  directory: string;
  files: string[];
  sha256: string | null;
  edited: boolean;
  too_large: TooLarge[];
}

export interface DraftProblem {
  finding_key: string;
  problems: string[];
  directory: string | null;
}

export interface UnpostedResult {
  finding_key: string;
  poc_job_id: string;
  status: string;
  reason: string | null;
}

export interface RatingChange {
  finding_key: string;
  labels: { impact: string; likelihood: string; severity: string };
  in_force: { impact: string | null; likelihood: string | null; severity: string | null };
  rating_source: string | null;
}

export interface DraftReport {
  triage_path: string;
  work_dir: string;
  drafts: Draft[];
  problems: DraftProblem[];
  results: UnpostedResult[];
  rating_changes: RatingChange[];
}

interface RootCauseStep {
  text: string;
  file: string;
  start_line: number;
  end_line: number;
  symbol: string | null;
}

interface RustPoc {
  language?: "rust";
  module_dir?: string;
  package: string;
  test_target: string;
  test_filter: string;
  cargo_flags: string;
}

interface GoPoc {
  language: "go";
  module_dir: string;
  package: string;
  test_filter: string;
  go_flags: string;
}

interface TypeScriptPoc {
  language: "typescript";
  project_dir: string;
  runner: "vitest" | "jest";
  runner_config: string;
  test_file: string;
  test_filter: string;
  environment_note?: string;
}

interface PythonPoc {
  language: "python";
  project_dir: string;
  test_file: string;
  test_filter: string;
  environment_note?: string;
}

interface SolidityPoc {
  language: "solidity";
  project_dir: string;
  test_file: string;
  test_contract: string;
  test_filter: string;
  environment_note?: string;
}

type LanguagePoc = RustPoc | GoPoc | TypeScriptPoc | PythonPoc | SolidityPoc;
type PocDetails = LanguagePoc & { pinned_exit: number; fixed_exit: number };

const POC_FIELDS: Record<PocLanguage, readonly string[]> = {
  rust: ["package", "test_target", "test_filter", "cargo_flags"],
  go: ["module_dir", "package", "test_filter", "go_flags"],
  typescript: ["project_dir", "runner", "runner_config", "test_file", "test_filter"],
  python: ["project_dir", "test_file", "test_filter"],
  solidity: ["project_dir", "test_file", "test_contract", "test_filter"],
};
const OPTIONAL_POC_FIELDS: Record<PocLanguage, readonly string[]> = { rust: ["module_dir"], go: [], typescript: ["environment_note"], python: ["environment_note"], solidity: ["environment_note"] };
const ALL_POC_FIELDS = [...new Set([...Object.values(POC_FIELDS).flat(), ...Object.values(OPTIONAL_POC_FIELDS).flat()])];
const MAY_BE_EMPTY: ReadonlySet<string> = new Set(["cargo_flags", "go_flags", "runner_config"]);
const GO_FLAG = /^(?:-race|-tags=[^\s,]+(?:,[^\s,]+)*)$/;
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f]/;
const TYPESCRIPT_TEST_FILE = /\.(?:ts|tsx|mts|cts)$/;
const PYTHON_TEST_FILE = /\.py$/;
const SOLIDITY_TEST_FILE = /\.sol$/;
const TEST_CONTRACT = /^[A-Za-z_][A-Za-z0-9_]*$/;

interface IssueText {
  trigger: string;
  poc_description: string;
  fix_description: string;
  title: string | null;
  summary: string | null;
  impact: string[] | null;
  root_cause: RootCauseStep[] | null;
}

interface Confirmed {
  job: PocJob;
  result: PocFindingResult;
  poc: PocDetails;
  issue: IssueText;
  files: Map<string, string>;
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf-8").digest("hex");
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function text(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

function draftRoot(directory: string): string {
  return dirname(dirname(directory));
}

function writeManifest(directory: string, manifest: DraftManifest): void {
  workWrite(draftRoot(directory), join(directory, MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
}

export function markerLine(findingKey: string, testPatchSha: string): string {
  return `<!-- secstant-poc ${findingKey} ${testPatchSha} -->`;
}

function firstLine(body: string): string {
  return (body.replace(/\r\n?/g, "\n").split("\n")[0] ?? "").trim();
}

export function hasMarker(comments: readonly IssueComment[], marker: string): boolean {
  return comments.some((comment) => firstLine(comment.body) === marker);
}

function hasBody(comments: readonly IssueComment[], body: string): boolean {
  const wanted = body.replace(/\r\n?/g, "\n").trim();
  return comments.some((comment) => comment.body.replace(/\r\n?/g, "\n").trim() === wanted);
}

function backtickFence(content: string, info: string): string {
  const longest = Math.max(0, ...[...content.matchAll(/`+/g)].map((match) => match[0].length));
  const marker = "`".repeat(Math.max(3, longest + 1));
  return `${marker}${info}\n${content.replace(/\n+$/, "")}\n${marker}`;
}

function collapsed(name: string, content: string): string {
  return ["<details>", `<summary>${name}</summary>`, "", backtickFence(content, "diff"), "", "</details>"].join("\n");
}

function oneParagraph(value: string): string {
  return value.replace(/\s+/g, " ").trim();
}

function capitalised(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function shellWord(value: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`;
}

function inDirectory(directory: string, command: string): string {
  return `cd ${shellWord(directory.startsWith("-") ? `./${directory}` : directory)} && ${command}`;
}

function goCommand(poc: GoPoc): string {
  const words = ["go", "test", "-count=1", "-timeout=0", "-vet=off", "-v", "-run", shellWord(poc.test_filter), ...poc.go_flags.split(/\s+/).filter(Boolean).map(shellWord), shellWord(poc.package)];
  const command = words.join(" ");
  return poc.module_dir === "." ? command : inDirectory(poc.module_dir, command);
}

function rustCommand(poc: RustPoc): string {
  const words = ["cargo", "nextest", "run"];
  words.push(...poc.cargo_flags.split(/\s+/).filter(Boolean).map(shellWord));
  words.push("-p", shellWord(poc.package));
  if (poc.test_target === "lib") words.push("--lib");
  else words.push("--test", shellWord(poc.test_target));
  words.push("-E", shellWord(poc.test_filter), "--no-fail-fast", "--no-tests=fail", "--no-capture");
  const command = words.join(" ");
  return poc.module_dir === undefined ? command : inDirectory(poc.module_dir, command);
}

function typescriptCommand(poc: TypeScriptPoc): string {
  const words = ["npx", shellWord(poc.runner)];
  if (poc.runner_config !== "") words.push("--config", shellWord(poc.runner_config));
  words.push(poc.runner === "vitest" ? "run" : "--runTestsByPath", shellWord(poc.test_file));
  const command = words.join(" ");
  return poc.project_dir === "." ? command : inDirectory(poc.project_dir, command);
}

function pythonCommand(poc: PythonPoc): string {
  const testFile = poc.test_file.startsWith("@") ? `./${poc.test_file}` : poc.test_file;
  const command = ["python3", "-m", "pytest", shellWord(`${testFile}::${poc.test_filter}`)].join(" ");
  return poc.project_dir === "." ? command : inDirectory(poc.project_dir, command);
}

function solidityCommand(poc: SolidityPoc): string {
  const words = ["forge", "test", "-vvv", "--match-path", shellWord(poc.test_file), "--match-contract", shellWord(`^${poc.test_contract}$`), "--match-test", shellWord(poc.test_filter)];
  const command = words.join(" ");
  return poc.project_dir === "." ? command : inDirectory(poc.project_dir, command);
}

const POC_COMMANDS: Record<PocLanguage, (poc: LanguagePoc) => string> = {
  rust: (poc) => rustCommand(poc as RustPoc),
  go: (poc) => goCommand(poc as GoPoc),
  typescript: (poc) => typescriptCommand(poc as TypeScriptPoc),
  python: (poc) => pythonCommand(poc as PythonPoc),
  solidity: (poc) => solidityCommand(poc as SolidityPoc),
};

export function reproduceCommand(poc: LanguagePoc): string {
  return POC_COMMANDS[poc.language ?? "rust"](poc);
}

function githubBlob(repository: string, commit: string, file: string, start: number, end: number): string {
  const path = file.split("/").map(encodeURIComponent).join("/");
  return `https://github.com/${repository}/blob/${commit}/${path}#L${start}${end > start ? `-L${end}` : ""}`;
}

const climbs = (path: string) => path.split("/").includes("..");

function relativePathProblem(field: string, path: string): string | null {
  if (path.startsWith("/") || climbs(path)) return `poc.${field} is not a relative path inside the repository`;
  return CONTROL_CHARACTER.test(path) ? `poc.${field} holds a control character` : null;
}

const PATH_PART = /^[A-Za-z0-9_.@][A-Za-z0-9_.+~@-]*$/;

function languagePathProblem(field: string, path: string): string | null {
  const basic = relativePathProblem(field, path);
  if (basic || (field === "project_dir" && path === ".")) return basic;
  if (path.split("/").some((part) => part === "." || part.includes("...") || !PATH_PART.test(part))) {
    return `poc.${field} holds a path part that is not allowed`;
  }
  return null;
}

function moduleDirProblem(directory: string): string | null {
  return relativePathProblem("module_dir", directory);
}

function goProblem(poc: GoPoc, findingKey: string): string | null {
  if (!poc.package.startsWith("./") || poc.package.includes("...") || climbs(poc.package)) return "poc.package does not name one package below ./";
  const test = `^TestPoc_${findingKey.replace(/-/g, "_")}$`;
  if (poc.test_filter !== test) return `poc.test_filter is not ${test}`;
  if (!poc.go_flags.split(/\s+/).filter(Boolean).every((flag) => GO_FLAG.test(flag))) return "poc.go_flags holds a flag other than -tags=<list> and -race";
  for (const field of ["package", "go_flags"] as const) {
    if (CONTROL_CHARACTER.test(poc[field])) return `poc.${field} holds a control character`;
  }
  return null;
}

function testName(findingKey: string): string {
  return findingKey.replace(/-/g, "_");
}

function typescriptProblem(poc: TypeScriptPoc, findingKey: string): string | null {
  const project = languagePathProblem("project_dir", poc.project_dir);
  if (project) return project;
  const file = languagePathProblem("test_file", poc.test_file);
  if (file) return file;
  if (!TYPESCRIPT_TEST_FILE.test(poc.test_file)) return "poc.test_file does not end in .ts, .tsx, .mts or .cts";
  if (poc.runner !== "vitest" && poc.runner !== "jest") return "poc.runner is not vitest or jest";
  if (poc.runner_config !== "") {
    const config = languagePathProblem("runner_config", poc.runner_config);
    if (config) return config;
  }
  const expected = `poc_${testName(findingKey)}`;
  if (poc.test_filter !== expected) return `poc.test_filter is not ${expected}`;
  return null;
}

function pythonProblem(poc: PythonPoc, findingKey: string): string | null {
  const project = languagePathProblem("project_dir", poc.project_dir);
  if (project) return project;
  const file = languagePathProblem("test_file", poc.test_file);
  if (file) return file;
  if (!PYTHON_TEST_FILE.test(poc.test_file)) return "poc.test_file does not end in .py";
  const expected = `test_poc_${testName(findingKey)}`;
  if (poc.test_filter !== expected) return `poc.test_filter is not ${expected}`;
  return null;
}

function solidityProblem(poc: SolidityPoc, findingKey: string): string | null {
  const project = languagePathProblem("project_dir", poc.project_dir);
  if (project) return project;
  const file = languagePathProblem("test_file", poc.test_file);
  if (file) return file;
  if (!SOLIDITY_TEST_FILE.test(poc.test_file)) return "poc.test_file does not end in .sol";
  if (!TEST_CONTRACT.test(poc.test_contract)) return "poc.test_contract is not a contract name of letters, digits and underscores";
  const expected = `^test_poc_${testName(findingKey)}\\(\\)$`;
  if (poc.test_filter !== expected) return `poc.test_filter is not ${expected}`;
  return null;
}

const POC_CHECKS: Record<PocLanguage, (poc: PocDetails, findingKey: string) => string | null> = {
  rust: (poc) => {
    const rust = poc as RustPoc;
    return rust.module_dir === undefined ? null : moduleDirProblem(rust.module_dir);
  },
  go: (poc, findingKey) => {
    const go = poc as GoPoc;
    return (go.module_dir === undefined ? null : moduleDirProblem(go.module_dir)) ?? goProblem(go, findingKey);
  },
  typescript: (poc, findingKey) => typescriptProblem(poc as TypeScriptPoc, findingKey),
  python: (poc, findingKey) => pythonProblem(poc as PythonPoc, findingKey),
  solidity: (poc, findingKey) => solidityProblem(poc as SolidityPoc, findingKey),
};

export function parsePoc(value: unknown, findingKey: string, sent: PocLanguage | undefined): PocDetails | string {
  if (!isObject(value)) return "the service result has no poc";
  const language = sent ?? "rust";
  if (value.language !== sent && !(sent === undefined && value.language === "rust")) {
    return value.language === undefined ? "the service result has no poc.language" : `the service result has poc.language ${JSON.stringify(value.language)} for a ${language} finding`;
  }
  if (sent === undefined && "module_dir" in value) return "the service result has poc.module_dir, which is not a field of a rust-patch-v1 finding";
  const fields = [...POC_FIELDS[language], ...OPTIONAL_POC_FIELDS[language].filter((field) => field in value)];
  const foreign = ALL_POC_FIELDS.find((field) => !fields.includes(field) && field in value);
  if (foreign) return `the service result has poc.${foreign}, which is not a field of a ${language} finding`;
  for (const field of ["pinned_exit", "fixed_exit"] as const) {
    if (!Number.isInteger(value[field])) return `the service result has no poc.${field}`;
  }
  let hasEnvironmentNote = false;
  let environmentNote: string | undefined;
  for (const field of fields) {
    if (field === "environment_note") {
      if (typeof value[field] !== "string") return `the service result has no poc.${field}`;
      hasEnvironmentNote = true;
      const cleaned = cleanEnvironmentNote(value[field]);
      environmentNote = cleaned === "" ? undefined : cleaned;
    } else if (MAY_BE_EMPTY.has(field) ? typeof value[field] !== "string" : !text(value[field])) {
      return `the service result has no poc.${field}`;
    }
  }
  if (environmentNote !== undefined && environmentNote.length > 4000) {
    return "the service result is refused, poc.environment_note is longer than 4000 characters";
  }
  if (value.pinned_exit !== 0 || value.fixed_exit !== 100) {
    return `the service reports confirmed with pinned exit ${String(value.pinned_exit)} and fixed exit ${String(value.fixed_exit)}, a confirmed PoC has 0 and 100`;
  }
  const copy: Record<string, unknown> = { ...value };
  if (hasEnvironmentNote) {
    if (environmentNote === undefined) delete copy.environment_note;
    else copy.environment_note = environmentNote;
  }
  const poc = copy as unknown as PocDetails;
  const problem = POC_CHECKS[language](poc, findingKey);
  return problem ? `the service result is refused, ${problem}` : poc;
}

function parseIssueText(value: unknown, scan: boolean): IssueText | string[] {
  if (!isObject(value)) return ["the service result has no issue text"];
  const problems: string[] = [];
  for (const field of ["trigger", "poc_description", "fix_description"] as const) {
    if (!text(value[field])) problems.push(`the service result has no issue.${field}`);
  }
  if (scan) {
    if (!text(value.title)) problems.push("the service result has no issue.title");
    if (!text(value.summary)) problems.push("the service result has no issue.summary");
    if (!Array.isArray(value.impact) || value.impact.length === 0 || value.impact.some((item) => !text(item))) problems.push("the service result has no issue.impact list");
    if (!Array.isArray(value.root_cause) || value.root_cause.length === 0) {
      problems.push("the service result has no issue.root_cause steps");
    } else {
      value.root_cause.forEach((step, index) => {
        if (!isObject(step) || !text(step.text) || !text(step.file) || !Number.isInteger(step.start_line) || !Number.isInteger(step.end_line) || (step.symbol !== null && typeof step.symbol !== "string")) {
          problems.push(`issue.root_cause[${index}] lacks text, file, start_line, end_line or symbol`);
        } else if ((step.start_line as number) < 1 || (step.end_line as number) < (step.start_line as number)) {
          problems.push(`issue.root_cause[${index}] has the line range ${String(step.start_line)} to ${String(step.end_line)}`);
        }
      });
    }
  }
  if (problems.length > 0) return problems;
  return {
    trigger: value.trigger as string,
    poc_description: value.poc_description as string,
    fix_description: value.fix_description as string,
    title: scan ? (value.title as string) : null,
    summary: scan ? (value.summary as string) : null,
    impact: scan ? (value.impact as string[]) : null,
    root_cause: scan ? (value.root_cause as RootCauseStep[]) : null,
  };
}

function verifiedFiles(result: PocFindingResult): Map<string, string> | string {
  const files = new Map<string, string>();
  for (const file of result.files) {
    if (!POC_FILE_NAMES.has(file.name)) return `the service returned the file name ${JSON.stringify(file.name)}, which is not a PoC file name`;
    if (sha256(file.text) !== file.sha256 || Buffer.byteLength(file.text, "utf-8") !== file.bytes) return `${file.name} does not match its sha256 or size`;
    files.set(file.name, file.text);
  }
  for (const name of ["test.patch", "fix.patch"]) {
    if (!files.has(name)) return `the service result has no ${name}`;
  }
  return files;
}

interface Loaded {
  confirmed: Map<string, Confirmed>;
  problems: Map<string, string[]>;
  results: UnpostedResult[];
}

async function loadResults(triage: TriageFile, workDir: string, service: ServiceClient): Promise<Loaded> {
  const confirmed = new Map<string, Confirmed>();
  const problems = new Map<string, string[]>();
  const results: UnpostedResult[] = [];
  const started = triage.jobs.filter((job) => job.poc_job_id);
  if (started.length === 0) throw new ToolError("no_jobs", "the batch has started no PoC job, run poc start first");
  for (const entry of started) {
    const job = await service.getPocJob(entry.poc_job_id!);
    const codebase = triage.codebases.find((candidate) => candidate.key === entry.codebase);
    if (!codebase) throw new ToolError("triage_invalid", `job ${job.id} names codebase ${entry.codebase}, which the triage file does not hold`);
    if (job.target.commit_sha !== codebase.commit_sha) {
      throw new ToolError("job_commit_mismatch", `job ${job.id} ran on ${job.target.commit_sha}, the triage file pins ${entry.codebase} at ${codebase.commit_sha}`);
    }
    if (typeof job.target.repository !== "string" || job.target.repository.toLowerCase() !== codebase.repository.toLowerCase()) {
      throw new ToolError("job_repository_mismatch", `job ${job.id} names the repository ${JSON.stringify(job.target.repository)}, the triage file has ${entry.codebase} as ${codebase.repository}`);
    }
    const finished = POC_JOB_STATUSES_DONE.has(job.status);
    for (const finding of job.findings) {
      if (!FINDING_KEY.test(finding.finding_key)) throw new ToolError("invalid_response", `job ${job.id} returned the finding key ${JSON.stringify(finding.finding_key)}`);
      if (!finished || finding.status !== "confirmed") {
        results.push({
          finding_key: finding.finding_key,
          poc_job_id: job.id,
          status: finding.status,
          reason: !finished && finding.status === "confirmed" ? `job ${job.id} is ${job.status}, a draft waits until it ends` : finding.error ? `${finding.error.code}: ${finding.error.message}` : finding.verdict_reason,
        });
        continue;
      }
      let result: PocFindingResult;
      try {
        result = await service.getPocFinding(job.id, finding.finding_key);
      } catch (error) {
        if (error instanceof SecstantApiError && error.code === "finding_not_ready") {
          problems.set(finding.finding_key, [`job ${job.id} lists it as confirmed but its result is not ready`]);
          continue;
        }
        throw error;
      }
      const issues: string[] = [];
      if (result.status !== "confirmed") issues.push(`the finding result is ${result.status}, the job lists it as confirmed`);
      const sent = entry.request.findings.find((candidate) => candidate.finding_key === finding.finding_key);
      const poc = parsePoc(result.poc, finding.finding_key, sent?.language);
      if (typeof poc === "string") issues.push(poc);
      const issue = parseIssueText(result.issue, result.source.kind === "scan_finding");
      if (Array.isArray(issue)) issues.push(...issue);
      const files = verifiedFiles(result);
      if (typeof files === "string") issues.push(files);
      if (issues.length > 0 || typeof poc === "string" || Array.isArray(issue) || typeof files === "string") {
        problems.set(finding.finding_key, issues);
        continue;
      }
      const directory = join(workDir, "pocs", finding.finding_key);
      for (const [name, content] of files) workWrite(workDir, join(directory, name), content);
      confirmed.set(finding.finding_key, { job, result, poc, issue, files });
    }
  }
  const accounted = new Set([...confirmed.keys(), ...problems.keys(), ...results.map((result) => result.finding_key)]);
  for (const finding of triage.findings.filter((entry) => entry.selected && !accounted.has(entry.finding_key))) {
    const job = triage.jobs.find((entry) => entry.codebase === finding.codebase);
    problems.set(finding.finding_key, [
      job?.poc_job_id ? `job ${job.poc_job_id} did not return this finding` : `no PoC job was started for codebase ${String(finding.codebase)}, run poc start`,
    ]);
  }
  return { confirmed, problems, results };
}

export interface IssueTemplate {
  name: string;
  preamble: string[];
  sections: { heading: string; comments: string[] }[];
}

function commentBlocks(lines: readonly string[]): string[] {
  const kept: string[] = [];
  let inComment = false;
  for (const line of lines) {
    if (!inComment && line.includes("<!--")) inComment = true;
    if (inComment) kept.push(line);
    if (inComment && line.includes("-->")) inComment = false;
  }
  return kept;
}

export function parseTemplate(name: string, raw: string): IssueTemplate {
  const body = raw.replace(/\r\n?/g, "\n").replace(/^---\n[\s\S]*?\n---\n/, "");
  const preamble: string[] = [];
  const sections: { heading: string; lines: string[] }[] = [];
  let inComment = false;
  for (const line of body.split("\n")) {
    const heading = !inComment ? /^##\s+(.+?)\s*$/.exec(line)?.[1] : undefined;
    if (heading !== undefined) {
      if (!ALLOWED_HEADINGS.includes(heading)) throw new ToolError("template_unsupported", `the issue template ${name} has the heading "## ${heading}", the allowed headings are ${ALLOWED_HEADINGS.join(", ")}`);
      sections.push({ heading, lines: [] });
    } else if (sections.length === 0) {
      preamble.push(line);
    } else {
      sections.at(-1)!.lines.push(line);
    }
    if (!inComment && line.includes("<!--")) inComment = true;
    if (inComment && line.includes("-->")) inComment = false;
  }
  for (const heading of FILLED_HEADINGS) {
    if (!sections.some((section) => section.heading === heading)) throw new ToolError("template_unsupported", `the issue template ${name} has no "## ${heading}" section`);
  }
  return { name, preamble: commentBlocks(preamble), sections: sections.map((section) => ({ heading: section.heading, comments: commentBlocks(section.lines) })) };
}

export interface TemplateChoice {
  path: string;
  sha256: string;
}

const TEMPLATE_HEADINGS = /^##\s+(Assets|Description|Recommendation|Resolution)\s*$/gm;

export function templateCandidates(checkout: Checkout, commitSha: string): { path: string; complete: boolean }[] {
  return listAt(checkout, commitSha, TEMPLATE_DIR)
    .filter((path) => path.toLowerCase().endsWith(".md"))
    .map((path) => {
      const found = new Set([...(readAt(checkout, commitSha, path) ?? "").matchAll(TEMPLATE_HEADINGS)].map((match) => match[1]));
      return { path, complete: found.size === 4 };
    });
}

export function chooseTemplate(triagePath: string, path: string | undefined): TemplateChoice | null {
  const triage = readTriage(triagePath);
  const checkout = readCheckout(triage.review_repo.checkout);
  const commit = triage.review_repo.commit_sha;
  if (path !== undefined) {
    const normalised = path.replace(/^\.\//, "");
    if (!normalised.startsWith(`${TEMPLATE_DIR}/`) || normalised.split("/").some((segment) => segment === "..")) {
      throw new ToolError("invalid_argument", `the issue template must be a file under ${TEMPLATE_DIR}/ in the checkout, got ${path}`);
    }
    const text = readAt(checkout, commit, normalised);
    if (text === null) throw new ToolError("unknown_template", `${normalised} does not exist in the checkout at ${commit.slice(0, 12)}`);
    parseTemplate(normalised, text);
    triage.review_repo.issue_template = { path: normalised, sha256: sha256(text) };
    writeTriage(triagePath, triage);
    return triage.review_repo.issue_template;
  }
  if (triage.review_repo.issue_template) return triage.review_repo.issue_template;
  const complete = templateCandidates(checkout, commit).filter((candidate) => candidate.complete);
  if (complete.length !== 1) return null;
  const text = readAt(checkout, commit, complete[0].path)!;
  triage.review_repo.issue_template = { path: complete[0].path, sha256: sha256(text) };
  writeTriage(triagePath, triage);
  return triage.review_repo.issue_template;
}

function loadTemplate(checkout: Checkout, triage: TriageFile): IssueTemplate {
  const choice = triage.review_repo.issue_template;
  if (!choice) {
    const candidates = templateCandidates(checkout, triage.review_repo.commit_sha);
    throw new ToolError(
      "template_required",
      `no issue template is chosen for new issues. The checkout holds ${candidates.map((candidate) => `${candidate.path}${candidate.complete ? "" : " (lacks a template heading)"}`).join(", ") || "none"}. Ask the user which one to use and pass it with --template <path> or template`,
      null,
      { templates: candidates },
    );
  }
  const text = readAt(checkout, triage.review_repo.commit_sha, choice.path);
  if (text === null) throw new ToolError("unknown_template", `${choice.path} does not exist in the checkout at ${triage.review_repo.commit_sha.slice(0, 12)}`);
  if (sha256(text) !== choice.sha256) throw new ToolError("template_changed", `${choice.path} differs from the template the user chose, name it again with --template`);
  return parseTemplate(choice.path, text);
}

function article(word: string): string {
  return /^[aeiou]/i.test(word) ? "an" : "a";
}

interface Rating {
  impact: string;
  likelihood: string;
  severity: string;
}

function ratingOf(finding: TriageFinding): Rating {
  return { impact: finding.impact ?? "", likelihood: finding.likelihood ?? "", severity: finding.severity ?? "" };
}

function sourceLines(checkout: Checkout, codebase: Pick<TriageCodebase, "path" | "commit_sha">, file: string): string[] | null {
  const read = readSourceAt(checkout, codebase, codebase.commit_sha, file);
  return read.found ? read.text.replace(/\r\n?/g, "\n").split("\n") : null;
}

export function renderNewIssueBody(
  template: IssueTemplate,
  parts: { summary: string; steps: { text: string; fence: string | null }[]; assets: string[]; rating: Rating; impactRationale: string; likelihoodRationale: string; recommendation: string },
): string {
  const description = [
    parts.summary.trim(),
    ...parts.steps.flatMap((step) => [step.text.trim(), ...(step.fence ? [step.fence] : [])]),
    `This issue has ${article(parts.rating.impact)} ${parts.rating.impact} impact. ${oneParagraph(parts.impactRationale)}`,
    `This issue has ${article(parts.rating.likelihood)} ${parts.rating.likelihood} likelihood. ${oneParagraph(parts.likelihoodRationale)}`,
  ];
  const filled: Record<string, string> = {
    Assets: parts.assets.join(", "),
    Description: description.join("\n\n"),
    Recommendation: parts.recommendation.trim(),
  };
  const out: string[] = [];
  if (template.preamble.length > 0) out.push(template.preamble.join("\n"), "");
  for (const section of template.sections) {
    out.push(`## ${section.heading}`, "");
    if (filled[section.heading] !== undefined) out.push(filled[section.heading], "");
    if (section.comments.length > 0) out.push(section.comments.join("\n"), "");
  }
  return `${out.join("\n").replace(/\n+$/, "")}\n`;
}

interface CommentParts {
  marker: string;
  repository: string;
  commit: string;
  summary: string | null;
  rating: Rating;
  labelRating: Rating | null;
  trigger: string;
  impact: string[] | null;
  requirements: string[];
  rootCause: RootCauseStep[] | null;
  poc: PocDetails;
  pocDescription: string;
  fixDescription: string;
  testPatch: string;
  fixPatch: string;
}

function ratingText(rating: Rating): string {
  return `${capitalised(rating.severity)} (impact ${rating.impact}, likelihood ${rating.likelihood})`;
}

function inlineCode(text: string): string {
  let longest = 0;
  for (const match of text.matchAll(/`+/g)) longest = Math.max(longest, match[0].length);
  const fence = "`".repeat(longest + 1);
  return `${fence}${text.startsWith("`") ? " " : ""}${text}${text.endsWith("`") ? " " : ""}${fence}`;
}

function sameRating(a: Rating, b: Rating): boolean {
  return a.severity === b.severity && a.impact === b.impact && a.likelihood === b.likelihood;
}

export function renderWriteUp(parts: CommentParts): { full: string; first: string; second: string; testBlock: string; fixBlock: string } {
  const short = parts.commit.slice(0, 12);
  const exitCodes = parts.poc.language === undefined || parts.poc.language === "rust";
  const environmentNote = "environment_note" in parts.poc ? parts.poc.environment_note : undefined;
  const testBlock = collapsed("test.patch", parts.testPatch);
  const fixBlock = collapsed("fix.patch", parts.fixPatch);
  const head: string[] = [
    parts.marker,
    "",
    "## Verdict",
    "",
    `Confirmed on \`${parts.repository}\` at \`${parts.commit}\`. The test passes on that commit${exitCodes ? " (exit 0)" : ""} and fails with the fix applied${exitCodes ? " (exit 100)" : ""}.`,
  ];
  if (parts.summary) head.push("", "## Summary", "", parts.summary.trim());
  head.push("", "## Severity", "", `${ratingText(parts.rating)}.`);
  if (parts.labelRating && !sameRating(parts.rating, parts.labelRating)) head.push(`The issue labels rate it ${ratingText(parts.labelRating)}.`);
  head.push("", "## Trigger", "", parts.trigger.trim());
  if (parts.impact) head.push("", "## Impact", "", ...parts.impact.map((item) => `- ${oneParagraph(item)}`));
  head.push("", "## Requirements", "", ...parts.requirements.map((item) => `- ${oneParagraph(item)}`));
  head.push("", "## Affected version", "", `[\`${short}\`](https://github.com/${parts.repository}/tree/${parts.commit}) of \`${parts.repository}\`.`);
  if (parts.rootCause) {
    head.push(
      "",
      "## Root cause",
      "",
      ...parts.rootCause.map((step, index) => `${index + 1}. ${oneParagraph(step.text)} ([\`${basename(step.file)}\`](${githubBlob(parts.repository, parts.commit, step.file, step.start_line, step.end_line)}))`),
    );
  }
  head.push(
    "",
    "## Proof of concept",
    "",
    parts.pocDescription.trim(),
    "",
    "To reproduce:",
    "",
    `1. Check out \`${parts.repository}\` at \`${parts.commit}\`.`,
    "2. Save the `test.patch` below and apply it with `git apply test.patch`.",
    "3. Run the following from the checkout.",
    "",
    backtickFence(reproduceCommand(parts.poc), ""),
    ...(environmentNote === undefined ? [] : [`Environment note: ${inlineCode(environmentNote)}`]),
    "",
    `The test passes on the pinned commit. With \`fix.patch\` also applied it fails${exitCodes ? " with exit code 100" : ""}.`,
    "",
    testBlock,
    "",
    "## Suggested fix",
    "",
    parts.fixDescription.trim(),
  );
  const full = `${[...head, "", fixBlock].join("\n")}\n`;
  const first = `${[...head, "", "`fix.patch` is in the next comment."].join("\n")}\n`;
  const second = `${["`fix.patch` for the proof of concept above.", "", fixBlock].join("\n")}\n`;
  return { full, first, second, testBlock, fixBlock };
}

export function splitWriteUp(
  writeUp: ReturnType<typeof renderWriteUp>,
  pocDirectory: string,
): { comments: string[]; tooLarge: TooLarge[] } {
  if (writeUp.full.length <= COMMENT_LIMIT) return { comments: [writeUp.full], tooLarge: [] };
  if (writeUp.first.length <= COMMENT_LIMIT && writeUp.second.length <= COMMENT_LIMIT) return { comments: [writeUp.first, writeUp.second], tooLarge: [] };
  const tooLarge: TooLarge[] = [];
  if (writeUp.testBlock.length > COMMENT_LIMIT || writeUp.first.length > COMMENT_LIMIT) {
    tooLarge.push({ file: "test.patch", path: join(pocDirectory, "test.patch"), characters: writeUp.testBlock.length });
  }
  if (writeUp.second.length > COMMENT_LIMIT) tooLarge.push({ file: "fix.patch", path: join(pocDirectory, "fix.patch"), characters: writeUp.fixBlock.length });
  return { comments: [], tooLarge };
}


export { overlappingIssues, type Overlap } from "./poc-sources";

interface FormatContext {
  checkout: Checkout;
  codebases: readonly TriageCodebase[];
}

function sourceSetFor(context: FormatContext, titlePath: string, cache: Map<string, Set<string> | null>): Set<string> | null {
  if (cache.has(titlePath)) return cache.get(titlePath)!;
  const { key, rest } = splitKey(titlePath);
  const codebase = context.codebases.find((entry) => entry.key === key);
  const lines = codebase ? sourceLines(context.checkout, codebase, rest) : null;
  const set = lines ? new Set(lines.map((line) => line.trim())) : null;
  cache.set(titlePath, set);
  return set;
}

function existsInCodebases(context: FormatContext, path: string): boolean {
  const relative = path.replace(/\/+$/, "");
  return context.codebases.some((codebase) => {
    const inner = join(context.checkout.top, codebase.path);
    return existsSync(join(inner, ".git")) && git(inner, ["cat-file", "-e", "--end-of-options", `${codebase.commit_sha}:${relative}`]).ok;
  });
}

interface MarkdownLine {
  n: number;
  raw: string;
  kind: "text" | "fence_open" | "fence_close" | "fenced";
  visible: string;
  comments: string[];
  info: string;
}

function markdownLines(lines: readonly string[]): { lines: MarkdownLine[]; openFence: boolean } {
  const out: MarkdownLine[] = [];
  let fence: { char: string; length: number } | null = null;
  let inComment = false;
  lines.forEach((raw, index) => {
    const n = index + 1;
    if (fence) {
      const close = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(raw);
      if (close && close[1][0] === fence.char && close[1].length >= fence.length) {
        fence = null;
        out.push({ n, raw, kind: "fence_close", visible: "", comments: [], info: "" });
      } else {
        out.push({ n, raw, kind: "fenced", visible: "", comments: [], info: "" });
      }
      return;
    }
    let visible = "";
    const comments: string[] = [];
    let rest = raw;
    let comment = "";
    while (rest.length > 0) {
      if (inComment) {
        const end = rest.indexOf("-->");
        if (end < 0) {
          comment += rest;
          rest = "";
        } else {
          comments.push(`${comment}${rest.slice(0, end + 3)}`);
          comment = "";
          rest = rest.slice(end + 3);
          inComment = false;
        }
      } else {
        const start = rest.indexOf("<!--");
        if (start < 0) {
          visible += rest;
          rest = "";
        } else {
          visible += rest.slice(0, start);
          rest = rest.slice(start + 4);
          const abrupt = /^-?>/.exec(rest);
          if (abrupt) {
            comments.push(`<!--${abrupt[0]}`);
            rest = rest.slice(abrupt[0].length);
          } else {
            comment = "<!--";
            inComment = true;
          }
        }
      }
    }
    if (comment) comments.push(comment);
    const open = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(visible);
    if (open && !(open[1][0] === "`" && open[2].includes("`"))) {
      fence = { char: open[1][0], length: open[1].length };
      out.push({ n, raw, kind: "fence_open", visible, comments, info: open[2].trim() });
      return;
    }
    out.push({ n, raw, kind: "text", visible, comments, info: "" });
  });
  return { lines: out, openFence: fence !== null };
}

function descriptionParagraphs(lines: readonly string[]): string[] {
  const paragraphs: string[] = [];
  let current: string[] = [];
  const flush = () => {
    if (current.length > 0) paragraphs.push(current.join(" "));
    current = [];
  };
  for (const line of markdownLines(lines).lines) {
    if (line.kind !== "text") {
      flush();
      continue;
    }
    if (line.visible.trim() === "") {
      if (line.comments.length === 0) flush();
    } else current.push(line.visible.trim());
  }
  flush();
  return paragraphs;
}

const STATED_LEVEL = "(critical|high|medium|med|low|informational)";

function statedLevels(paragraph: string, axis: "impact" | "likelihood"): string[] {
  const pattern = new RegExp(`\\b${STATED_LEVEL}\\s+${axis}\\b|\\b${axis}\\s+(?:is|of)\\s+(?:an?\\s+)?${STATED_LEVEL}\\b`, "gi");
  return [...paragraph.matchAll(pattern)].map((match) => levelWord(match[1] ?? match[2]));
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function labelProblems(labels: readonly string[], repositoryLabels: ReadonlySet<string> | null, rating: Rating): string[] {
  const problems: string[] = [];
  if (labels.length === 0) problems.push("issue_labels is empty, a new issue needs its labels");
  for (const label of labels) {
    if (repositoryLabels && !repositoryLabels.has(label)) problems.push(`the label ${label} does not exist in the review repository`);
  }
  const axis = labels.flatMap((label) => {
    const parsed = axisLabel(label);
    return parsed ? [{ label, ...parsed }] : [];
  });
  const informationalLabel = labels.some((label) => label.toLowerCase() === "informational");
  if (informationalLabel && axis.length > 0) problems.push(`the informational label joins ${axis.map((entry) => entry.label).join(" and ")}, informational replaces both axis labels`);
  const informational = [rating.impact, rating.likelihood, rating.severity].every((value) => value === "informational");
  if (informational) {
    if (!informationalLabel) problems.push("the rating is informational on all three axes, the issue needs the informational label");
    return problems;
  }
  if (informationalLabel) problems.push(`the informational label needs a rating informational on all three axes, the triage file rates impact ${rating.impact} and likelihood ${rating.likelihood}`);
  for (const axisName of ["impact", "likelihood"] as const) {
    const found = axis.filter((entry) => entry.axis === axisName);
    if (found.length === 0) problems.push(`the issue has no ${axisName} label, its ${axisName} rating is ${rating[axisName]}`);
    else if (found.length > 1) problems.push(`the issue has more than one ${axisName} label: ${found.map((entry) => entry.label).join(", ")}`);
    else if (found[0].level !== levelWord(rating[axisName])) problems.push(`the label ${found[0].label} disagrees with the ${axisName} rating ${rating[axisName]}`);
  }
  return problems;
}

export function newIssueProblems(body: string, labels: readonly string[], rating: { impact: string; likelihood: string } | null, context: FormatContext): string[] {
  const problems: string[] = [];
  const lines = body.replace(/\r\n?/g, "\n").split("\n");
  const sections = new Map<string, string[]>();
  const titles: { line: number; path: string }[] = [];
  const fenced: { line: number; text: string; title: string | null }[] = [];
  let current: string | null = null;
  let fenceTitle: string | null = null;
  const own = ownRepositories(context.codebases.map((codebase) => codebase.repository));
  const scanned = markdownLines(lines);
  for (const entry of scanned.lines) {
    const { n, raw: line } = entry;
    if (entry.kind === "fence_open") {
      const language = (entry.info.split(/\s+/)[0] ?? "").toLowerCase();
      const title = /title="([^"]+)"/.exec(entry.info)?.[1] ?? null;
      if (COMMAND_FENCES.has(language)) problems.push(`line ${n}: a ${language} fence, the body takes source fences only`);
      if (title === null) problems.push(`line ${n}: a code fence with no title="path::symbol"`);
      else titles.push({ line: n, path: title.split("::", 1)[0].trim() });
      fenceTitle = title;
      if (current !== null) sections.get(current)!.push(line);
      continue;
    }
    if (entry.kind === "fence_close") {
      fenceTitle = null;
      if (current !== null) sections.get(current)!.push(line);
      continue;
    }
    if (entry.kind === "fenced") {
      fenced.push({ line: n, text: line, title: fenceTitle });
      if (current !== null) sections.get(current)!.push(line);
      continue;
    }
    const visible = entry.visible;
    if (/^#{1,6} /.test(visible)) {
      const heading = visible.trim();
      if (!ALLOWED_HEADINGS.some((name) => heading === `## ${name}`)) problems.push(`line ${n}: the heading "${heading}" is not one of ${ALLOWED_HEADINGS.map((item) => `## ${item}`).join(", ")}`);
      current = heading;
      if (!sections.has(current)) sections.set(current, []);
      continue;
    }
    if (current === null && visible.trim() !== "") problems.push(`line ${n}: text before the first heading`);
    if (current !== null) sections.get(current)!.push(line);
    for (const match of visible.matchAll(LINE_REF)) problems.push(`line ${n}: the line reference ${match[0]}, quote the code instead`);
    for (const match of visible.matchAll(INTERNAL_PATH)) {
      if (!existsInCodebases(context, match[0])) problems.push(`line ${n}: ${match[0]} refers to the review's own material`);
    }
    for (const match of visible.matchAll(INTERNAL_ID)) problems.push(`line ${n}: ${match[0]} is an internal id`);
    problems.push(...markupProblems(withoutCodeSpans(visible), `line ${n}`, own));
  }
  if (scanned.openFence) problems.push("a code fence is not closed");

  const assets = new Set<string>();
  for (const line of sections.get("## Assets") ?? []) {
    for (const token of line.trim().split(/[,\s]+/)) {
      const cleaned = token.replace(/^[`*[\]()]+|[`*[\]()]+$/g, "");
      if (cleaned.includes("/")) assets.add(cleaned);
    }
  }
  if (!sections.has("## Assets")) problems.push("the body has no ## Assets section");
  for (const title of titles) {
    if (title.path.includes("/") && !assets.has(title.path)) problems.push(`line ${title.line}: the fence quotes ${title.path}, which ## Assets does not list`);
  }

  const sources = new Map<string, Set<string> | null>();
  for (const line of fenced) {
    const stripped = line.text.trim();
    if (!stripped || /^(?:\/\/|#|--)\s*(?:@audit\b|\.\.\.)/.test(stripped)) continue;
    if (/^```/.test(stripped)) problems.push(`line ${line.line}: a fenced line starts with three backticks`);
    if (line.title === null) continue;
    const path = line.title.split("::", 1)[0].trim();
    const known = sourceSetFor(context, path, sources);
    if (known === null) problems.push(`line ${line.line}: ${path} is not a file of a confirmed codebase at its pinned commit`);
    else if (!known.has(stripped)) problems.push(`line ${line.line}: the fenced line "${stripped}" is not in ${path} at the pinned commit`);
  }

  const misc = labels.some((label) => label.toLowerCase() === "misc");
  const description = sections.get("## Description");
  if (!description) problems.push("the body has no ## Description section");
  else if (rating && !(rating.impact === "informational" && rating.likelihood === "informational")) {
    const paragraphs = descriptionParagraphs(description);
    if (misc) {
      for (const axis of ["impact", "likelihood"] as const) {
        const wrong = paragraphs.flatMap((paragraph) => statedLevels(paragraph, axis)).filter((level) => level !== levelWord(rating[axis]));
        if (wrong.length > 0) problems.push(`## Description states ${[...new Set(wrong)].join(" and ")} ${axis}, the rating is ${levelWord(rating[axis])} ${axis}`);
      }
    } else if (paragraphs.length < 2) {
      problems.push("## Description needs an impact paragraph and a likelihood paragraph at its end");
    } else {
      const impact = escapeRegExp(levelWord(rating.impact));
      const likelihood = escapeRegExp(levelWord(rating.likelihood));
      if (!new RegExp(`\\b${impact}\\b.*\\bimpact\\b|\\bimpact\\b.*\\b${impact}\\b`, "i").test(paragraphs.at(-2)!)) {
        problems.push(`the second-to-last paragraph of ## Description does not state ${levelWord(rating.impact)} impact`);
      }
      if (!new RegExp(`\\b${likelihood}\\b.*\\blikelihood\\b|\\blikelihood\\b.*\\b${likelihood}\\b`, "i").test(paragraphs.at(-1)!)) {
        problems.push(`the last paragraph of ## Description does not state ${levelWord(rating.likelihood)} likelihood`);
      }
    }
  }
  const recommendation = sections.get("## Recommendation");
  if (!recommendation) problems.push("the body has no ## Recommendation section");
  else {
    const textValue = descriptionParagraphs(recommendation).join(" ").trim();
    if (!textValue) problems.push("## Recommendation is empty");
    else if (PLACEHOLDER.test(textValue)) problems.push("## Recommendation is a placeholder");
  }
  if (body.length > COMMENT_LIMIT) problems.push(`the issue body has ${body.length} characters, over GitHub's limit of ${COMMENT_LIMIT}`);
  return problems;
}

const WRITE_UP_HEADINGS = new Set(["Verdict", "Summary", "Severity", "Trigger", "Impact", "Requirements", "Affected version", "Root cause", "Proof of concept", "Suggested fix"].map((name) => `## ${name}`));
const WRITE_UP_HTML = /^(?:<details>|<\/details>|<summary>(?:test|fix)\.patch<\/summary>)$/;

function withoutCodeSpans(text: string): string {
  return text.replace(/(`+)(?!`)[\s\S]*?(?<!`)\1(?!`)/g, (span) => " ".repeat(span.length));
}

function writeUpTextProblems(comment: string, index: number, marker: string, repositories: readonly string[]): string[] {
  const problems: string[] = [];
  const own = ownRepositories(repositories);
  for (const line of markdownLines(comment.replace(/\r\n?/g, "\n").split("\n")).lines) {
    if (line.kind !== "text") continue;
    const where = `comment ${index + 1} line ${line.n}`;
    for (const span of line.comments) {
      if (!(index === 0 && line.n === 1 && span === marker)) problems.push(`${where}: an HTML comment, which GitHub hides when it shows the comment`);
    }
    const visible = withoutCodeSpans(line.visible);
    const trimmed = visible.trim();
    if (/^ {0,3}#{1,6}(?:\s|$)/.test(visible) && !WRITE_UP_HEADINGS.has(trimmed)) problems.push(`${where}: the heading "${trimmed}" is not a heading of the write-up`);
    if (/^ {0,3}(?:=+|-{2,})\s*$/.test(visible) && trimmed !== "") problems.push(`${where}: a line that turns the text above it into a heading`);
    if (!WRITE_UP_HTML.test(trimmed)) problems.push(...markupProblems(visible, where, own));
  }
  return problems;
}

function markupProblems(visible: string, where: string, own: (url: string) => boolean): string[] {
  const problems: string[] = [];
  if (/<\/?[A-Za-z][^>]*>/.test(visible)) problems.push(`${where}: raw HTML`);
  for (const match of visible.matchAll(/(?<![\w.@/`-])@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\/[A-Za-z0-9_.-]+)?/g)) {
    problems.push(`${where}: the mention ${match[0]}, which notifies that account`);
  }
  for (const match of visible.matchAll(/!\[[^\]]*\]\s*[([]/g)) problems.push(`${where}: an image ${match[0]}`);
  for (const match of visible.matchAll(/(?<!!)\[[^\]]*\]\(\s*<?([^)\s>]*)/g)) {
    if (!own(match[1])) problems.push(`${where}: a link to ${match[1] || "an empty address"}`);
  }
  if (/^ {0,3}\[[^\]]+\]:\s*\S/.test(visible)) problems.push(`${where}: a link reference definition`);
  for (const match of visible.matchAll(/<?\b(?:https?:\/\/|www\.)[^\s<>)\]]+/gi)) {
    const url = match[0].replace(/^</, "");
    const inLink = visible.slice(0, match.index).endsWith("(") || visible.slice(0, match.index).endsWith("(<");
    if (!inLink && !own(url)) problems.push(`${where}: a link to ${url}`);
  }
  return problems;
}

function ownRepositories(repositories: readonly string[]): (url: string) => boolean {
  const allowed = repositories.map((repository) => `https://github.com/${repository.toLowerCase()}/`);
  return (url) => allowed.some((prefix) => url.toLowerCase().startsWith(prefix));
}

export function commentProblems(comments: readonly string[], marker: string, repositories: readonly string[] = []): string[] {
  const problems: string[] = [];
  if (comments.length === 0) problems.push("the draft has no comment");
  else if (firstLine(comments[0]) !== marker || comments[0].split("\n")[0] !== marker) problems.push(`the first line of the first comment is not ${marker}`);
  comments.forEach((comment, index) => {
    if (comment.trim() === "") problems.push(`comment ${index + 1} is empty`);
    if (comment.length > COMMENT_LIMIT) problems.push(`comment ${index + 1} has ${comment.length} characters, over GitHub's limit of ${COMMENT_LIMIT}`);
    if (index > 0 && comment.includes("<!-- secstant-poc ")) problems.push(`comment ${index + 1} carries a marker line, only the first comment does`);
    problems.push(...writeUpTextProblems(comment, index, marker, repositories));
  });
  return problems;
}

interface DraftContent {
  manifest: DraftManifest;
  body: string | null;
  comments: string[];
}

export function draftHash(content: DraftContent): string {
  const { manifest } = content;
  return sha256(
    JSON.stringify({
      kind: manifest.kind,
      repository: manifest.repository,
      issue: manifest.kind === "comment" ? manifest.issue : null,
      title: manifest.kind === "new_issue" ? manifest.title : null,
      labels: manifest.kind === "new_issue" ? manifest.labels : null,
      body: content.body,
      comments: content.comments,
    }),
  );
}

function readManifest(directory: string): DraftManifest {
  const path = join(directory, MANIFEST);
  const raw = workRead(draftRoot(directory), path);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new ToolError("draft_unreadable", `${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (
    !isObject(parsed) ||
    parsed.version !== 1 ||
    typeof parsed.finding_key !== "string" ||
    (parsed.kind !== "comment" && parsed.kind !== "new_issue") ||
    typeof parsed.repository !== "string" ||
    !Array.isArray(parsed.comment_files) ||
    !Array.isArray(parsed.problems) ||
    !Array.isArray(parsed.too_large) ||
    typeof parsed.marker !== "string" ||
    typeof parsed.codebase !== "string"
  ) {
    throw new ToolError("draft_unreadable", `${path} is not a draft manifest`);
  }
  if (parsed.kind === "comment" && !(Number.isInteger(parsed.issue) && (parsed.issue as number) > 0)) throw new ToolError("draft_unreadable", `${path} names no issue to comment on`);
  if (parsed.kind === "new_issue") {
    if (!text(parsed.title) || /[\r\n]/.test(parsed.title)) throw new ToolError("draft_unreadable", `${path} has no one-line title`);
    if (!Array.isArray(parsed.labels) || parsed.labels.some((label) => typeof label !== "string")) throw new ToolError("draft_unreadable", `${path} has no label list`);
    if (parsed.body_file !== BODY_FILE) throw new ToolError("draft_unreadable", `${path} has no body file`);
  }
  for (const file of parsed.comment_files) {
    if (typeof file !== "string" || !/^comment-\d+\.md$/.test(file)) throw new ToolError("draft_unreadable", `${path} lists the comment file ${JSON.stringify(file)}`);
  }
  return parsed as unknown as DraftManifest;
}

function readContent(directory: string): DraftContent {
  const manifest = readManifest(directory);
  const read = (file: string) => {
    const path = join(directory, file);
    if (!workExists(draftRoot(directory), path)) throw new ToolError("draft_unreadable", `${path} is missing`);
    return workRead(draftRoot(directory), path);
  };
  return { manifest, body: manifest.kind === "new_issue" ? read(BODY_FILE) : null, comments: manifest.comment_files.map(read) };
}

function writeContent(directory: string, content: DraftContent): void {
  const root = draftRoot(directory);
  workRemove(root, directory);
  workMkdir(root, directory);
  if (content.body !== null) workWrite(root, join(directory, BODY_FILE), content.body);
  content.comments.forEach((comment, index) => workWrite(root, join(directory, `comment-${index + 1}.md`), comment));
  writeManifest(directory, content.manifest);
}

export interface PostedPart {
  file: string;
  comment_url: string | null;
  found_existing: boolean;
}

export interface PostedEntry {
  finding_key: string;
  kind: DraftKind;
  sha256: string;
  repository: string;
  issue: number | null;
  issue_url: string | null;
  created_issue: boolean;
  labels: string[] | null;
  parts: PostedPart[];
  complete: boolean;
  updated_at: string;
}

export interface PostedFile {
  version: 1;
  posts: PostedEntry[];
}

export function readPosted(workDir: string): PostedFile {
  const path = join(workDir, POSTED_FILE);
  if (!workExists(workDir, path)) return { version: 1, posts: [] };
  const raw = workRead(workDir, path);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new ToolError("posted_unreadable", `${path} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!isObject(parsed) || parsed.version !== 1 || !Array.isArray(parsed.posts)) throw new ToolError("posted_unreadable", `${path} is not a record of posted issues`);
  return parsed as unknown as PostedFile;
}

function writePosted(workDir: string, posted: PostedFile): void {
  workWrite(workDir, join(workDir, POSTED_FILE), `${JSON.stringify(posted, null, 2)}\n`);
}

function postedEntry(posted: PostedFile, findingKey: string, hash: string): PostedEntry | undefined {
  return posted.posts.find((entry) => entry.finding_key === findingKey && entry.sha256 === hash);
}

export async function readRepositoryLabels(repository: string, fetchFn: typeof fetch): Promise<Set<string>> {
  const raw = await githubPages<Record<string, unknown>>(`${GITHUB_API}/repos/${repoPath(repository)}/labels?per_page=100`, "the labels", repository, fetchFn);
  return new Set(raw.map((label) => label.name).filter((name): name is string => typeof name === "string"));
}

function findExistingIssue(issues: readonly Issue[], title: string, body: string): Issue | undefined {
  const wanted = body.replace(/\r\n?/g, "\n").trim();
  return issues.find((issue) => issue.title === title && issue.body.replace(/\r\n?/g, "\n").trim() === wanted);
}

export interface DraftOptions {
  template?: string;
}

interface Planned {
  findingKey: string;
  finding: TriageFinding;
  confirmed: Confirmed;
  kind: DraftKind;
  issue: number | null;
  codebase: TriageCodebase;
}

function plan(triage: TriageFile, loaded: Loaded, problems: Map<string, string[]>, issueNumbers: ReadonlySet<number> | null): Planned[] {
  const dropped = (findingKey: string, confirmed: Confirmed) =>
    loaded.results.push({ finding_key: findingKey, poc_job_id: confirmed.job.id, status: confirmed.result.status, reason: "an overlap decision is drop, the finding gets no post" });
  const planned: Planned[] = [];
  for (const [findingKey, confirmed] of loaded.confirmed) {
    const sent = triage.jobs.find((job) => job.poc_job_id === confirmed.job.id);
    if (!sent?.request.findings.some((entry) => entry.finding_key === findingKey)) {
      loaded.results.push({
        finding_key: findingKey,
        poc_job_id: confirmed.job.id,
        status: confirmed.result.status,
        reason: `PoC job ${confirmed.job.id} returned this finding, but the request the triage file stored for it does not hold it, so it gets no draft`,
      });
      continue;
    }
    const finding = triage.findings.find((entry) => entry.finding_key === findingKey);
    const add = (problem: string) => problems.set(findingKey, [...(problems.get(findingKey) ?? []), problem]);
    if (!finding) {
      add("the triage file does not hold this finding");
      continue;
    }
    const codebase = triage.codebases.find((entry) => entry.key === finding.codebase);
    if (!codebase) {
      add(`the finding's codebase ${String(finding.codebase)} is not confirmed`);
      continue;
    }
    if (finding.source.kind === "issue") {
      planned.push({ findingKey, finding, confirmed, kind: "comment", issue: finding.source.number, codebase });
      continue;
    }
    const attach = finding.overlaps.filter((overlap) => overlap?.decision === "attach");
    if (finding.overlaps.some((overlap) => overlap?.decision === "drop")) {
      dropped(findingKey, confirmed);
      continue;
    }
    if (attach.length > 1) {
      add("more than one overlap is attach");
      continue;
    }
    if (attach.length === 1) {
      const issue = attach[0].issue;
      if (!(Number.isInteger(issue) && (issue as number) > 0)) add("the attach overlap names no issue number");
      else if (issueNumbers && !issueNumbers.has(issue as number)) add(`the attach overlap names issue #${String(issue)}, which the review repository does not have`);
      else planned.push({ findingKey, finding, confirmed, kind: "comment", issue: issue as number, codebase });
      continue;
    }
    planned.push({ findingKey, finding, confirmed, kind: "new_issue", issue: null, codebase });
  }
  return planned;
}

function render(planned: Planned, triage: TriageFile, checkout: Checkout, template: IssueTemplate | null, workDir: string): { content: DraftContent; problems: string[] } {
  const { confirmed, finding, codebase } = planned;
  const testPatch = confirmed.files.get("test.patch")!;
  const fixPatch = confirmed.files.get("fix.patch")!;
  const marker = markerLine(planned.findingKey, sha256(testPatch));
  const rating = ratingOf(finding);
  const scan = planned.kind === "new_issue";
  const problems: string[] = [];
  const label = finding.label_rating;
  const writeUp = renderWriteUp({
    marker,
    repository: confirmed.job.target.repository,
    commit: confirmed.job.target.commit_sha,
    summary: scan ? confirmed.issue.summary : null,
    rating,
    labelRating: label ? { impact: label.impact, likelihood: label.likelihood, severity: label.severity } : null,
    trigger: confirmed.issue.trigger,
    impact: scan ? confirmed.issue.impact : null,
    requirements: finding.requirements ?? [],
    rootCause: scan ? confirmed.issue.root_cause : null,
    poc: confirmed.poc,
    pocDescription: confirmed.issue.poc_description,
    fixDescription: confirmed.issue.fix_description,
    testPatch,
    fixPatch,
  });
  const split = splitWriteUp(writeUp, join(workDir, "pocs", planned.findingKey));
  let body: string | null = null;
  if (planned.kind === "new_issue") {
    const steps = (confirmed.issue.root_cause ?? []).map((step) => {
      const lines = sourceLines(checkout, codebase, step.file);
      const path = `${codebase.key}/${step.file}`;
      if (lines === null) {
        problems.push(`root cause file ${step.file} does not exist in ${codebase.key} at ${codebase.commit_sha.slice(0, 12)}`);
        return { text: oneParagraph(step.text), fence: null, path };
      }
      if (step.end_line > lines.length) {
        problems.push(`root cause lines ${step.start_line} to ${step.end_line} of ${step.file} run past its ${lines.length} lines`);
        return { text: oneParagraph(step.text), fence: null, path };
      }
      const symbol = step.symbol && !step.symbol.includes('"') ? step.symbol.trim() : null;
      const dot = step.file.lastIndexOf(".");
      const language = dot >= 0 ? (FENCE_LANGUAGES[step.file.slice(dot)] ?? "") : "";
      const info = `${language}${language ? " " : ""}title="${path}${symbol ? `::${symbol}` : ""}"`;
      const quoted = lines.slice(step.start_line - 1, step.end_line).join("\n");
      return { text: oneParagraph(step.text), fence: `\`\`\`${info}\n${quoted}\n\`\`\``, path };
    });
    const assets = [...new Set(steps.map((step) => step.path))];
    body = renderNewIssueBody(template!, {
      summary: confirmed.issue.summary ?? "",
      steps,
      assets,
      rating,
      impactRationale: finding.impact_rationale ?? "",
      likelihoodRationale: finding.likelihood_rationale ?? "",
      recommendation: confirmed.issue.fix_description,
    });
  }
  const manifest: DraftManifest = {
    version: 1,
    finding_key: planned.findingKey,
    kind: planned.kind,
    repository: triage.review_repo.repository,
    issue: planned.issue,
    title: planned.kind === "new_issue" ? oneParagraph(confirmed.issue.title ?? "") : null,
    labels: planned.kind === "new_issue" ? [...(finding.issue_labels ?? [])] : null,
    template: planned.kind === "new_issue" ? template!.name : null,
    codebase: codebase.key,
    marker,
    body_file: planned.kind === "new_issue" ? BODY_FILE : null,
    comment_files: split.comments.map((_, index) => `comment-${index + 1}.md`),
    rendered_sha256: "",
    too_large: split.tooLarge,
    problems: [],
  };
  const content: DraftContent = { manifest, body, comments: split.comments };
  manifest.rendered_sha256 = draftHash(content);
  return { content, problems };
}

function checkContent(content: DraftContent, rating: Rating, context: FormatContext, repositoryLabels: ReadonlySet<string> | null): string[] {
  const { manifest } = content;
  if (manifest.too_large.length > 0) return [];
  const problems = commentProblems(content.comments, manifest.marker, context.codebases.map((codebase) => codebase.repository));
  if (manifest.kind === "new_issue") {
    problems.push(...labelProblems(manifest.labels ?? [], repositoryLabels, rating));
    problems.push(...newIssueProblems(content.body ?? "", manifest.labels ?? [], rating, context));
  }
  return problems;
}

async function statusOf(
  content: DraftContent,
  hash: string,
  posted: PostedFile,
  readComments: (issue: number) => Promise<IssueComment[]>,
  allIssues: () => Promise<Issue[]>,
): Promise<DraftStatus> {
  const { manifest } = content;
  if (manifest.too_large.length > 0) return "too_large";
  if (postedEntry(posted, manifest.finding_key, hash)?.complete) return "posted";
  let issue = manifest.kind === "comment" ? manifest.issue : null;
  if (manifest.kind === "new_issue") {
    issue = postedEntry(posted, manifest.finding_key, hash)?.issue ?? findExistingIssue(await allIssues(), manifest.title!, content.body!)?.number ?? null;
    if (issue === null) return "ready";
  }
  const comments = await readComments(issue!);
  if (!hasMarker(comments, manifest.marker)) return "ready";
  return content.comments.slice(1).every((comment) => hasBody(comments, comment)) ? "already_posted" : "ready";
}

function draftOf(directory: string, content: DraftContent, hash: string, status: DraftStatus): Draft {
  const { manifest } = content;
  return {
    finding_key: manifest.finding_key,
    kind: manifest.kind,
    status,
    repository: manifest.repository,
    issue: manifest.issue,
    title: manifest.title,
    labels: manifest.labels,
    directory,
    files: [...(content.body !== null ? [join(directory, BODY_FILE)] : []), ...manifest.comment_files.map((file) => join(directory, file))],
    sha256: status === "too_large" ? null : hash,
    edited: hash !== manifest.rendered_sha256,
    too_large: manifest.too_large,
  };
}

function ratingChanges(triage: TriageFile): RatingChange[] {
  return triage.findings
    .filter((finding) => finding.label_rating !== null && (finding.label_rating.severity !== finding.severity || finding.label_rating.impact !== finding.impact || finding.label_rating.likelihood !== finding.likelihood))
    .map((finding) => ({
      finding_key: finding.finding_key,
      labels: finding.label_rating!,
      in_force: { impact: finding.impact, likelihood: finding.likelihood, severity: finding.severity },
      rating_source: finding.rating_source,
    }));
}

function memoByKey<T>(load: (key: string) => Promise<T>): (key: string) => Promise<T> {
  const cache = new Map<string, Promise<T>>();
  return (key) => {
    if (!cache.has(key)) cache.set(key, load(key));
    return cache.get(key)!;
  };
}

function memo<T>(load: () => Promise<T>): () => Promise<T> {
  let value: Promise<T> | null = null;
  return () => (value ??= load());
}

function commentReader(repository: string, fetchFn: typeof fetch): (issue: number) => Promise<IssueComment[]> {
  const cache = new Map<number, Promise<IssueComment[]>>();
  return (issue) => {
    if (!cache.has(issue)) cache.set(issue, readIssueComments(repository, issue, fetchFn));
    return cache.get(issue)!;
  };
}

interface Prepared {
  triage: TriageFile;
  workDir: string;
  checkout: Checkout;
  loaded: Loaded;
  problems: Map<string, string[]>;
  planned: Planned[];
  template: IssueTemplate | null;
  templateProblem: string | null;
  allIssues: () => Promise<Issue[]>;
  scanFiles: (scanId: string) => Promise<PocScanFindings>;
  posted: PostedFile;
}

async function prepare(triagePath: string, deps: PocIssueDeps, chooseFor: DraftOptions | null): Promise<Prepared> {
  const triage = readTriage(triagePath);
  const conflicts = requestConflicts(triage);
  if (conflicts.length > 0) {
    throw new ToolError(
      conflicts.some((conflict) => !conflict.pending) ? "batch_started" : "submit_pending",
      `the triage file no longer matches a PoC job request it sent, restore it before you draft or post:\n- ${conflicts.map((conflict) => conflict.text).join("\n- ")}`,
    );
  }
  const workDir = dirname(triagePath);
  const checkout = readCheckout(triage.review_repo.checkout);
  if (checkout.repository.toLowerCase() !== triage.review_repo.repository.toLowerCase()) {
    throw new ToolError("checkout_changed", `${checkout.top} is a checkout of ${checkout.repository}, the triage file names ${triage.review_repo.repository}`);
  }
  const repository = triage.review_repo.repository;
  const loaded = await loadResults(triage, workDir, await deps.service());
  const problems = new Map(loaded.problems);
  const needsIssues = [...loaded.confirmed.values()].some((entry) => entry.result.source.kind === "scan_finding");
  const allIssues = memo(() => readIssues(repository, "all", deps.fetch));
  const issueNumbers = needsIssues ? new Set((await allIssues()).map((issue) => issue.number)) : null;
  const planned = plan(triage, loaded, problems, issueNumbers);
  if (chooseFor?.template !== undefined) triage.review_repo.issue_template = chooseTemplate(triagePath, chooseFor.template);
  else if (chooseFor && planned.some((entry) => entry.kind === "new_issue")) triage.review_repo.issue_template = chooseTemplate(triagePath, undefined);
  let template: IssueTemplate | null = null;
  let templateProblem: string | null = null;
  if (planned.some((entry) => entry.kind === "new_issue")) {
    try {
      template = loadTemplate(checkout, triage);
    } catch (error) {
      if (!(error instanceof ToolError) || !["template_required", "unknown_template", "template_changed", "template_unsupported"].includes(error.code)) throw error;
      templateProblem = error.message;
    }
  }
  const scanFiles = memoByKey((scanId: string) => deps.service().then((service) => service.pocScanFindings(scanId)));
  return { triage, workDir, checkout, loaded, problems, planned, template, templateProblem, allIssues, scanFiles, posted: readPosted(workDir) };
}

function draftKind(kind: DraftKind, issue: number | null): string {
  return kind === "comment" ? `a comment on issue #${String(issue)}` : "a new issue";
}

function staleProblems(entry: Planned, content: DraftContent, rendered: DraftContent, directory: string): string[] {
  const { manifest } = content;
  const problems: string[] = [];
  if (manifest.kind !== entry.kind || manifest.issue !== entry.issue) {
    problems.push(`the draft is ${draftKind(manifest.kind, manifest.issue)}, the triage file now asks for ${draftKind(entry.kind, entry.issue)}`);
  }
  const labels = entry.finding.issue_labels ?? [];
  if (entry.kind === "new_issue" && JSON.stringify(manifest.labels) !== JSON.stringify(labels)) {
    problems.push(`the draft has the labels ${(manifest.labels ?? []).join(", ")}, the triage file has ${labels.join(", ")}. Make them agree in ${join(directory, MANIFEST)}, or delete ${directory} to render it again`);
  }
  if (problems.length === 0 && draftHash(content) === manifest.rendered_sha256 && rendered.manifest.rendered_sha256 !== manifest.rendered_sha256) {
    problems.push("the draft no longer matches the job results and the triage file, run poc issues draft again");
  }
  return problems;
}

async function overlapProblems(entry: Planned, content: DraftContent, prepared: Prepared): Promise<string[]> {
  if (content.manifest.kind !== "new_issue") return [];
  const problems: string[] = [];
  const own = new Set(prepared.posted.posts.filter((record) => record.finding_key === entry.findingKey && record.issue !== null).map((record) => record.issue));
  const issues = await prepared.allIssues();
  const created = content.body !== null && content.manifest.title !== null ? findExistingIssue(issues, content.manifest.title, content.body) : undefined;
  if (created) own.add(created.number);
  const source = entry.confirmed.result.source;
  const files: string[] = [];
  if (source.kind === "scan_finding") {
    const scanned = (await prepared.scanFiles(source.scan_id)).findings.find((finding) => finding.finding_id === source.finding_id);
    if (!scanned) problems.push(`scan ${source.scan_id} no longer lists ${source.finding_id}, so the overlap check cannot run`);
    else files.push(...scanned.code_references.map((reference) => reference.file));
  }
  const decided = new Set(entry.finding.overlaps.filter((overlap) => ["attach", "new_issue", "drop"].includes(overlap?.decision as string)).map((overlap) => overlap.issue));
  for (const overlap of overlappingIssues(issues, entry.codebase.key, files)) {
    if (!decided.has(overlap.issue) && !own.has(overlap.issue)) {
      problems.push(`issue #${overlap.issue} "${overlap.title}" overlaps it on ${overlap.files.join(", ")} and the triage file records no decision for it`);
    }
  }
  return problems;
}

export async function draftIssues(triagePath: string, deps: PocIssueDeps, options: DraftOptions = {}): Promise<DraftReport> {
  const prepared = await prepare(triagePath, deps, options);
  const { triage, workDir, checkout, loaded, problems, planned, template, templateProblem, allIssues, posted } = prepared;
  const repository = triage.review_repo.repository;
  const repositoryLabels = planned.some((entry) => entry.kind === "new_issue") ? await readRepositoryLabels(repository, deps.fetch) : null;
  const context: FormatContext = { checkout, codebases: triage.codebases };
  const readComments = commentReader(repository, deps.fetch);

  const drafts: Draft[] = [];
  const blocked: DraftProblem[] = [];
  const draftsRoot = join(workDir, DRAFTS_DIR);
  for (const entry of planned) {
    const directory = join(draftsRoot, entry.findingKey);
    const findingProblems = [...(problems.get(entry.findingKey) ?? [])];
    problems.delete(entry.findingKey);
    if (entry.kind === "new_issue" && template === null) {
      blocked.push({ finding_key: entry.findingKey, problems: [...findingProblems, templateProblem!], directory: null });
      continue;
    }
    let content: DraftContent;
    const existing = workExists(workDir, join(directory, MANIFEST)) ? readContent(directory) : null;
    const keptEdits =
      existing !== null && existing.manifest.kind === entry.kind && existing.manifest.issue === entry.issue && draftHash(existing) !== existing.manifest.rendered_sha256;
    const rendered = render(entry, triage, checkout, template, workDir);
    findingProblems.push(...rendered.problems);
    if (keptEdits) {
      content = existing!;
    } else {
      content = rendered.content;
      writeContent(directory, content);
    }
    findingProblems.push(...staleProblems(entry, content, rendered.content, directory));
    findingProblems.push(...(await overlapProblems(entry, content, prepared)));
    findingProblems.push(...checkContent(content, ratingOf(entry.finding), context, repositoryLabels));
    content.manifest.problems = findingProblems;
    writeManifest(directory, content.manifest);
    if (findingProblems.length > 0) {
      blocked.push({ finding_key: entry.findingKey, problems: findingProblems, directory });
      continue;
    }
    const hash = draftHash(content);
    drafts.push(draftOf(directory, content, hash, await statusOf(content, hash, posted, readComments, allIssues)));
  }
  for (const [findingKey, list] of problems) blocked.push({ finding_key: findingKey, problems: list, directory: null });
  const keys = new Set(planned.map((entry) => entry.findingKey));
  for (const name of workList(workDir, draftsRoot)) {
    if (keys.has(name) || !FINDING_KEY.test(name)) continue;
    const directory = join(draftsRoot, name);
    let stale: DraftContent | null = null;
    try {
      stale = readContent(directory);
    } catch {
      stale = null;
    }
    if (stale && draftHash(stale) === stale.manifest.rendered_sha256) {
      workRemove(workDir, directory);
      continue;
    }
    const reason = `${directory} holds an edited or unreadable draft for a finding that gets no draft now, delete it once its edits are no longer needed`;
    if (stale) {
      stale.manifest.problems = [reason];
      writeManifest(directory, stale.manifest);
    }
    const known = blocked.find((entry) => entry.finding_key === name);
    if (known) known.problems.push(reason);
    else blocked.push({ finding_key: name, problems: [reason], directory });
  }
  return { triage_path: triagePath, work_dir: workDir, drafts, problems: blocked, results: loaded.results, rating_changes: ratingChanges(triage) };
}

export function listDrafts(triagePath: string): { directory: string; content: DraftContent; sha256: string }[] {
  const workDir = dirname(triagePath);
  const root = join(workDir, DRAFTS_DIR);
  return workList(workDir, root)
    .filter((name) => FINDING_KEY.test(name) && workExists(workDir, join(root, name, MANIFEST)))
    .sort()
    .map((name) => {
      const directory = join(root, name);
      const content = readContent(directory);
      return { directory, content, sha256: draftHash(content) };
    });
}

interface GithubCreated {
  number: number | null;
  html_url: string | null;
  labels: string[];
}

async function githubPost(repository: string, url: string, payload: Record<string, unknown>, what: string, fetchFn: typeof fetch): Promise<Record<string, unknown>> {
  const resolved = await resolveReviewToken();
  if (!resolved) throw new ToolError("review_token_missing", reviewTokenMissingMessage(repository));
  const token = resolved.token;
  let response: Response;
  try {
    response = await fetchFn(url, {
      method: "POST",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
      },
      body: JSON.stringify(payload),
      redirect: "manual",
      signal: AbortSignal.timeout(POST_TIMEOUT_MS),
    });
  } catch (error) {
    throw new ToolError(
      "github_outcome_unknown",
      `sending ${what} failed (${error instanceof Error ? error.message : String(error)}) and GitHub may have received it. Run poc issues post again: it reads the issue before it sends anything`,
    );
  }
  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    if (githubRateLimited(response)) throw new ToolError("github_rate_limited", `GitHub rate-limited ${what}, nothing was posted for it, try again later`);
    if (response.status === 401) {
      if (resolved.source === "gh") invalidateGhToken();
      throw new ToolError("review_token_rejected", refusedMessage(resolved.source));
    }
    throw new ToolError("github_post_failed", `GitHub answered ${response.status} to ${what}${detail ? `: ${detail.slice(0, 300)}` : ""}`, response.status);
  }
  const parsed = (await response.json().catch(() => null)) as unknown;
  if (!isObject(parsed)) throw new ToolError("github_unexpected", `GitHub returned no object for ${what}`);
  return parsed;
}

function createdOf(value: Record<string, unknown>): GithubCreated {
  return {
    number: Number.isInteger(value.number) ? (value.number as number) : null,
    html_url: typeof value.html_url === "string" ? value.html_url : null,
    labels: Array.isArray(value.labels)
      ? value.labels.map((label) => (typeof label === "string" ? label : isObject(label) ? label.name : null)).filter((name): name is string => typeof name === "string")
      : [],
  };
}

export interface PostOutcome {
  finding_key: string;
  kind: DraftKind;
  status: DraftStatus;
  issue: number | null;
  issue_url: string | null;
  sent: number;
  skipped: string[];
}

export interface PostReport {
  triage_path: string;
  posted_path: string;
  outcomes: PostOutcome[];
}

async function currentProblems(findingKey: string, draft: { directory: string; content: DraftContent }, prepared: Prepared): Promise<string[]> {
  const entry = prepared.planned.find((candidate) => candidate.findingKey === findingKey);
  const known = prepared.problems.get(findingKey) ?? [];
  if (!entry) {
    const result = prepared.loaded.results.find((candidate) => candidate.finding_key === findingKey);
    const reasons = [...known, ...(result?.reason ? [result.reason] : [])];
    return [`the finding gets no draft now${reasons.length > 0 ? `: ${reasons.join("; ")}` : ""}`];
  }
  if (entry.kind === "new_issue" && prepared.template === null) return [...known, prepared.templateProblem!];
  const rendered = render(entry, prepared.triage, prepared.checkout, prepared.template, prepared.workDir);
  return [...known, ...rendered.problems, ...staleProblems(entry, draft.content, rendered.content, draft.directory), ...(await overlapProblems(entry, draft.content, prepared))];
}

export interface Approval {
  finding_key: string;
  sha256: string;
}

export async function postDrafts(triagePath: string, approvals: readonly Approval[], deps: PocIssueDeps): Promise<PostReport> {
  if (approvals.length === 0) throw new ToolError("nothing_approved", "no draft is approved, nothing was posted");
  if (!(await resolveReviewToken())) throw new ToolError("review_token_missing", reviewTokenMissingMessage(readTriage(triagePath).review_repo.repository));
  const prepared = await prepare(triagePath, deps, null);
  const { triage, workDir, checkout } = prepared;
  const repository = triage.review_repo.repository;
  const context: FormatContext = { checkout, codebases: triage.codebases };
  const available = new Map(listDrafts(triagePath).map((entry) => [entry.content.manifest.finding_key, entry]));
  const earlier = readPosted(workDir);

  const refusals: string[] = [];
  const chosen: { directory: string; content: DraftContent; sha256: string }[] = [];
  const seen = new Set<string>();
  for (const approval of approvals) {
    if (seen.has(approval.finding_key)) {
      refusals.push(`${approval.finding_key}: approved twice`);
      continue;
    }
    seen.add(approval.finding_key);
    const draft = available.get(approval.finding_key);
    if (!draft) refusals.push(`${approval.finding_key}: no draft exists, run poc issues draft`);
    else if (draft.content.manifest.repository !== repository) refusals.push(`${approval.finding_key}: the draft is for ${draft.content.manifest.repository}, the batch posts to ${repository}`);
    else if (draft.sha256 !== approval.sha256) refusals.push(`${approval.finding_key}: the draft's sha256 is ${draft.sha256}, the approved value is ${approval.sha256}`);
    else if (draft.content.manifest.too_large.length > 0) refusals.push(`${approval.finding_key}: the draft is too_large`);
    else if (draft.content.manifest.problems.length > 0) refusals.push(`${approval.finding_key}: the draft is blocked: ${draft.content.manifest.problems.join("; ")}`);
    else {
      const current = await currentProblems(approval.finding_key, draft, prepared);
      if (current.length > 0) {
        refusals.push(...current.map((problem) => `${approval.finding_key}: ${problem}`));
        continue;
      }
      const created = earlier.posts.find((record) => record.finding_key === approval.finding_key && record.kind === "new_issue" && record.issue !== null && record.sha256 !== approval.sha256);
      if (draft.content.manifest.kind === "new_issue" && created) {
        refusals.push(`${approval.finding_key}: issue #${created.issue} was created for this finding from an earlier version of its draft, post the rest by hand or remove its entry from ${POSTED_FILE} to file another issue`);
      } else chosen.push(draft);
    }
  }
  if (refusals.length > 0) throw new ToolError("draft_not_approved", `nothing was posted:\n- ${refusals.join("\n- ")}`, null, { refusals });

  const repositoryLabels = chosen.some((entry) => entry.content.manifest.kind === "new_issue") ? await readRepositoryLabels(repository, deps.fetch) : null;
  const problems = chosen.flatMap((entry) => {
    const key = entry.content.manifest.finding_key;
    const planned = prepared.planned.find((candidate) => candidate.findingKey === key);
    if (!planned) return [`${key}: the triage file plans no draft for this finding`];
    return checkContent(entry.content, ratingOf(planned.finding), context, repositoryLabels).map((problem) => `${key}: ${problem}`);
  });
  if (problems.length > 0) throw new ToolError("draft_invalid", `nothing was posted:\n- ${problems.join("\n- ")}`, null, { problems });

  const posted = readPosted(workDir);
  const outcomes: PostOutcome[] = [];
  const allIssues = memo(() => readIssues(repository, "all", deps.fetch));
  for (const entry of chosen) {
    const { manifest } = entry.content;
    const current = readContent(entry.directory);
    if (draftHash(current) !== entry.sha256) throw new ToolError("draft_changed", `${manifest.finding_key}: the draft changed while posting, nothing more was posted`, null, { outcomes });
    let record = postedEntry(posted, manifest.finding_key, entry.sha256);
    if (record?.complete) {
      outcomes.push({ finding_key: manifest.finding_key, kind: manifest.kind, status: "posted", issue: record.issue, issue_url: record.issue_url, sent: 0, skipped: ["posted earlier"] });
      continue;
    }
    if (!record) {
      record = {
        finding_key: manifest.finding_key,
        kind: manifest.kind,
        sha256: entry.sha256,
        repository,
        issue: manifest.kind === "comment" ? manifest.issue : null,
        issue_url: null,
        created_issue: false,
        labels: manifest.labels,
        parts: [],
        complete: false,
        updated_at: new Date().toISOString(),
      };
      posted.posts.push(record);
    }
    const save = () => {
      record!.updated_at = new Date().toISOString();
      writePosted(workDir, posted);
    };
    const outcome: PostOutcome = { finding_key: manifest.finding_key, kind: manifest.kind, status: "posted", issue: record.issue, issue_url: record.issue_url, sent: 0, skipped: [] };
    outcomes.push(outcome);

    if (manifest.kind === "new_issue" && record.issue === null) {
      const found = findExistingIssue(await allIssues(), manifest.title!, current.body!);
      if (found) {
        record.issue = found.number;
        record.issue_url = found.htmlUrl || null;
        outcome.skipped.push(`issue #${found.number} with this title and body exists`);
        save();
      } else {
        const created = createdOf(await githubPost(repository, `${GITHUB_API}/repos/${repoPath(repository)}/issues`, { title: manifest.title, body: current.body, labels: manifest.labels }, `the new issue for ${manifest.finding_key}`, deps.fetch));
        outcome.sent += 1;
        if (created.number === null) throw new ToolError("github_unexpected", `GitHub created the issue for ${manifest.finding_key} but returned no number`, null, { outcomes });
        record.issue = created.number;
        record.issue_url = created.html_url;
        record.created_issue = true;
        save();
        const missing = (manifest.labels ?? []).filter((label) => !created.labels.includes(label));
        if (missing.length > 0) {
          throw new ToolError(
            "labels_dropped",
            `GitHub created issue #${created.number} for ${manifest.finding_key} without the labels ${missing.join(", ")}. The token may lack triage rights. Add the labels by hand, then run poc issues post again to post its comments`,
            null,
            { outcomes },
          );
        }
      }
    }
    outcome.issue = record.issue;
    outcome.issue_url = record.issue_url;

    const issue = record.issue!;
    const comments = await readIssueComments(repository, issue, deps.fetch);
    for (const [index, comment] of current.comments.entries()) {
      const file = manifest.comment_files[index];
      if (record.parts.some((part) => part.file === file)) {
        outcome.skipped.push(`${file} posted earlier`);
        continue;
      }
      const present = index === 0 ? hasMarker(comments, manifest.marker) : hasBody(comments, comment);
      if (present) {
        record.parts.push({ file, comment_url: null, found_existing: true });
        outcome.skipped.push(`${file} is already on issue #${issue}`);
        save();
        continue;
      }
      const created = createdOf(await githubPost(repository, `${GITHUB_API}/repos/${repoPath(repository)}/issues/${issue}/comments`, { body: comment }, `${file} of ${manifest.finding_key} on issue #${issue}`, deps.fetch));
      outcome.sent += 1;
      record.parts.push({ file, comment_url: created.html_url, found_existing: false });
      save();
    }
    record.complete = true;
    save();
    if (outcome.sent === 0) outcome.status = "already_posted";
  }
  return { triage_path: triagePath, posted_path: join(workDir, POSTED_FILE), outcomes };
}
