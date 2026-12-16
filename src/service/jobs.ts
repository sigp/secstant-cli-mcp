import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ToolError, errorBody, errorText } from "../kernel/errors";
import { SecstantApiError, SecstantConnectionError, delay } from "../kernel/http";
import { jobFailureSentence, type AccountResponse, type Estimate, type JobAccepted, type JobRequest, type RequoteAnswer, type Scan, type ScanListEntry, type ServiceClient, type Team } from "./api";
import { MAX_SCOPE_PATH_LENGTH, checkBaseIsAncestor, invalid, isObjectId, isRequestableRef, isValidScopePath, parseRepository, readAdvertisement, repositoryLabel, resolveRef, type Repository } from "./github";
import { SignInError, configDir } from "./credentials";
import { collectEstimationFiles } from "./repository-files";

type EstimateReason = "diff_scan" | "cost_limit" | "plan";

interface EstimateRequirement {
  required: boolean;
  reasons: EstimateReason[];
}

export interface JobInput {
  repository: string;
  ref?: string;
  base?: string;
  baseLastScan?: boolean;
  scope?: string[];
  team?: string;
  recover?: boolean;
  pinTeam?: boolean;
  expectedAccountId?: string;
  token?: string;
  estimateId?: string;
  guidance?: string;
}

export interface ResolvedJob {
  repository: Repository;
  commitSha: string;
  refName: string | null;
  baseSha: string | null;
  baseScanId: string | null;
  scope: string[];
  teamId: string | null;
  token: string | undefined;
  account: AccountResponse;
  guidance: string | null;
}

interface LastScan {
  scanId: string;
  commitSha: string;
  createdAt: string;
}

const MAX_SCOPE_PATHS = 200;
export const MAX_GUIDANCE_BYTES = 16384;
const MAX_REF_LENGTH = 255;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const REASON_TEXT: Record<EstimateReason, string> = {
  diff_scan: "a scan of changes needs one",
  cost_limit: "the account has a scan cost limit",
  plan: "the account's plan requires one",
};

const POLL_MS = 15_000;
export const WAIT_OUTAGE_LIMIT_MS = 10 * 60_000;
export const ESTIMATE_TYPICAL_SECONDS = 1200;
export const SCAN_MINIMUM_SECONDS = 1800;
const LAST_SCAN_PAGE = 100;
const BASE_SHA = /^[0-9a-f]{40}$/i;

function comparePaths(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normalizeScopePath(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return "";
  const segments = trimmed.split("/").filter((segment) => segment !== "" && segment !== ".");
  return segments.length === 0 ? "." : segments.join("/");
}

function canonicalizeScopePaths(paths: readonly string[]): string[] {
  const normalized = [...new Set(paths.map(normalizeScopePath).filter(Boolean))];
  if (normalized.includes(".")) return [];
  normalized.sort((a, b) => a.length - b.length || comparePaths(a, b));
  const kept: string[] = [];
  for (const path of normalized) {
    if (!kept.some((root) => path !== root && path.startsWith(`${root}/`))) kept.push(path);
  }
  return kept.sort(comparePaths);
}

function validateScopePaths(input: readonly string[] | undefined): string[] {
  const paths = canonicalizeScopePaths(input ?? []);
  const bad = paths.find((path) => !isValidScopePath(path));
  if (bad !== undefined) {
    throw invalid(
      bad.length > MAX_SCOPE_PATH_LENGTH
        ? `a scope path is longer than ${MAX_SCOPE_PATH_LENGTH} characters, give shorter repository paths`
        : `${JSON.stringify(bad)} is not a path inside the repository, give paths relative to its root, without ".." or "\\"`,
    );
  }
  if (paths.length > MAX_SCOPE_PATHS) {
    throw invalid(`${paths.length} scope paths were given and at most ${MAX_SCOPE_PATHS} are accepted, name their parent directories instead`);
  }
  return paths;
}

function scopeFiles(scope: readonly string[]): { path: string }[] {
  return scope.length > 0 ? scope.map((path) => ({ path })) : [{ path: "." }];
}

function validateRef(input: string | undefined, what: string): string | undefined {
  const ref = input?.trim();
  if (!ref) return undefined;
  if (ref.length > MAX_REF_LENGTH) throw invalid(`the ${what} is longer than ${MAX_REF_LENGTH} characters, give a branch, a tag or a commit SHA`);
  if (isObjectId(ref)) return ref.toLowerCase();
  if (!isRequestableRef(ref)) {
    throw invalid(`${JSON.stringify(ref)} is not a valid ${what}, give a branch name, a tag name or a full commit SHA`);
  }
  return ref;
}

function validateToken(input: string | undefined): string | undefined {
  const token = input?.trim();
  if (!token) return undefined;
  if (token.length < 8 || token.length > 512 || /\s/.test(token)) {
    throw invalid("the GitHub token is not valid, give a personal access token with read access to the repository's contents");
  }
  return token;
}

export function validateGuidance(text: string | undefined, what = "the guidance"): string | undefined {
  if (text === undefined) return undefined;
  if (text.includes("\u0000")) throw invalid(`${what} contains a NUL character, remove it`);
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > MAX_GUIDANCE_BYTES) throw invalid(`${what} is ${bytes} bytes and at most ${MAX_GUIDANCE_BYTES} are accepted, shorten it`);
  return text.trim() ? text : undefined;
}

export function validateIdempotencyKey(input: string | undefined, recover = false, accountId?: string): string | undefined {
  const key = input?.trim();
  if (recover && (!key || !accountId?.trim())) throw invalid("scan recovery requires the original idempotency key and account ID");
  if (!key) return undefined;
  if (!UUID.test(key)) throw invalid("the idempotency key must be a UUID, use the key reported when the scan was first sent");
  return key;
}

export function estimateRequirement(account: AccountResponse, diffScan: boolean): EstimateRequirement {
  const reasons: EstimateReason[] = [];
  if (diffScan) reasons.push("diff_scan");
  if (account.company.scanEstimateCostLimitUsd != null) reasons.push("cost_limit");
  if (account.company.credits?.estimateRequired === true) reasons.push("plan");
  return { required: reasons.length > 0, reasons };
}

export function estimateReasonText(requirement: EstimateRequirement): string {
  return requirement.reasons.map((reason) => REASON_TEXT[reason]).join(", ");
}

function chooseTeam(teams: readonly Team[], requested: string | undefined, pinned = false): string | undefined {
  const mine = teams.filter((team) => team.member);
  if (pinned) {
    if (requested ? teams.some(team => team.id === requested) : mine.length === 0) return requested;
    const reason = requested ? `The original billing team ID (${requested}) is unavailable.` : "This scan was prepared without a team.";
    throw new ToolError("team_mismatch", `${reason} Check the original account’s scan history before starting a new scan.`);
  }
  if (requested) {
    const wanted = requested.trim().toLowerCase();
    const matches = teams.filter((team) => team.id === requested || team.name.toLowerCase() === wanted);
    if (matches.length === 1) return matches[0].id;
    throw new ToolError(
      "invalid_team",
      matches.length > 1
        ? `more than one team is named ${requested}, give the team id`
        : `no team ${requested}, teams: ${teams.map((team) => `${team.name} (${team.id})`).join(", ") || "none"}`,
    );
  }
  if (mine.length === 0) return undefined;
  if (mine.length === 1) return mine[0].id;
  throw new ToolError(
    "team_required",
    `you are in more than one team, choose one of: ${mine.map((team) => team.name).join(", ")}`,
  );
}

function repositoryKeyOf(cloneUrl: string): string | null {
  try {
    return parseRepository(cloneUrl).key;
  } catch {
    return null;
  }
}

function scannedCommit(scan: ScanListEntry, repository: Repository): string | null {
  const match = scan.repositories?.find((entry) =>
    entry.clone_url ? repositoryKeyOf(entry.clone_url) === repository.key : entry.name ? entry.name.toLowerCase() === repository.key : false,
  );
  return match?.commit_sha && BASE_SHA.test(match.commit_sha) ? match.commit_sha.toLowerCase() : null;
}

async function findLastCompletedScan(client: ServiceClient, repository: Repository): Promise<LastScan | null> {
  for (let offset = 0; ; ) {
    const page = await client.listScans({ limit: LAST_SCAN_PAGE, offset, status: "completed" });
    for (const scan of page.scans) {
      if (scan.status !== "completed") continue;
      const commitSha = scannedCommit(scan, repository);
      if (commitSha) return { scanId: scan.id, commitSha, createdAt: scan.created_date };
    }
    if (page.scans.length === 0 || page.scans.length < (page.limit ?? LAST_SCAN_PAGE)) return null;
    offset += page.scans.length;
  }
}

export async function resolveJob(client: ServiceClient, input: JobInput, fetchFn: typeof fetch = fetch): Promise<ResolvedJob> {
  return (await prepareJob(client, input, undefined, fetchFn)).job;
}

export async function prepareJob(client: ServiceClient, input: JobInput, signal?: AbortSignal, fetchFn: typeof fetch = fetch): Promise<{ job: ResolvedJob; service: ServiceClient }> {
  const repository = parseRepository(input.repository);
  const label = repositoryLabel(repository);
  const ref = validateRef(input.ref, "ref");
  const baseRef = validateRef(input.base, "base");
  if (input.recover && (!ref || !isObjectId(ref) || (baseRef && !BASE_SHA.test(baseRef)) || input.baseLastScan)) {
    throw invalid("scan recovery requires the original commit SHA and, for a diff, the original base SHA");
  }
  if (baseRef && input.baseLastScan) {
    throw new ToolError("invalid_argument", "give either a base ref or the last scan as the base, not both");
  }
  const scope = validateScopePaths(input.scope);
  const token = validateToken(input.token);
  const guidance = validateGuidance(input.guidance) ?? null;

  const probe = new AbortController();
  const advertised = readAdvertisement(repository, token, fetchFn, probe.signal);
  advertised.catch(() => undefined);
  let teamId: string | null;
  let account: AccountResponse;
  let service: ServiceClient;
  try {
    ({ account, client: service } = await client.bindAccount(signal));
    if (input.expectedAccountId !== undefined && input.expectedAccountId !== account.company.id) {
      throw new ToolError("account_mismatch", "This scan was prepared under a different account. Switch back using secstant login --account <name> or the secstant_account MCP tool before retrying.");
    }
    teamId = chooseTeam(await service.teams(signal), input.team, input.recover || input.pinTeam) ?? null;
  } catch (error) {
    probe.abort();
    throw error;
  }
  const advertisement = await advertised;
  const head = resolveRef(advertisement, repository, ref);

  let baseSha: string | null = null;
  let baseScanId: string | null = null;
  if (baseRef) {
    try {
      baseSha = resolveRef(advertisement, repository, baseRef).commitSha;
    } catch (error) {
      if (error instanceof ToolError && error.code === "ref_not_found") {
        throw new ToolError("base_ref_not_found", `${label} has no branch or tag named ${baseRef} to use as the base, give a branch, a tag or a full commit SHA`);
      }
      throw error;
    }
  } else if (input.baseLastScan) {
    const last = await findLastCompletedScan(service, repository);
    if (!last) {
      throw new ToolError("no_previous_scan", `the account has no completed scan of ${label} to use as the base, name the base commit instead`);
    }
    if (last.commitSha === head.commitSha) {
      throw new ToolError(
        "base_equals_head",
        `the last completed scan of ${label} (${last.scanId}) is of the same commit ${head.commitSha.slice(0, 12)}, name an earlier base commit`,
      );
    }
    baseSha = last.commitSha;
    baseScanId = last.scanId;
  }
  if (baseSha !== null) {
    if (!BASE_SHA.test(baseSha)) {
      throw new ToolError("invalid_argument", "the base must be a branch, a tag or a 40-character commit SHA");
    }
    await checkBaseIsAncestor(repository, baseSha, head.commitSha, token, fetchFn);
  }
  return { service, job: { repository, commitSha: head.commitSha, refName: head.refName, baseSha, baseScanId, scope, teamId, token, account, guidance } };
}

const JOB_ID_PREFIX = /^(scan|est)_/;
const SHORT_ID_LENGTH = 8;
const ID_SEARCH_PAGE = 100;
const ID_SEARCH_PAGES = 5;

export function shortId(id: string): string {
  return id.replace(JOB_ID_PREFIX, "").slice(0, SHORT_ID_LENGTH);
}

function bareJobId(value: string, prefix: "scan_" | "est_"): string {
  const trimmed = value.trim().toLowerCase();
  return trimmed.startsWith(prefix) ? trimmed.slice(prefix.length) : trimmed;
}

function fullJobId(value: unknown, prefix: "scan_" | "est_"): string | null {
  if (typeof value !== "string") return null;
  const bare = bareJobId(value, prefix);
  return UUID.test(bare) ? prefix + bare : null;
}

async function resolveJobId(kind: "scan" | "estimate", reference: string, page: (offset: number) => Promise<string[]>): Promise<string> {
  const prefix = kind === "scan" ? "scan_" : "est_";
  const full = fullJobId(reference, prefix);
  if (full) return full;
  const bare = bareJobId(reference, prefix);
  if (!/^[0-9a-f][0-9a-f-]*$/.test(bare)) throw new ToolError("invalid_argument", `${reference} is not ${kind === "scan" ? "a scan" : "an estimate"} id`);
  let match: string | undefined;
  for (let index = 0; index < ID_SEARCH_PAGES; index += 1) {
    const ids = await page(index * ID_SEARCH_PAGE);
    for (const id of ids) {
      if (!id.toLowerCase().replace(JOB_ID_PREFIX, "").startsWith(bare)) continue;
      if (match !== undefined && match !== id) throw new ToolError("invalid_argument", `${reference} matches multiple ${kind}s, give more of the id`);
      match = id;
    }
    if (ids.length < ID_SEARCH_PAGE) break;
  }
  if (match !== undefined) return match;
  throw new ToolError("unknown_id", `No recent ${kind} starts with ${reference}. Use the full ID for older jobs.`);
}

const listedScanDates = new Map<string, string | undefined>();

async function listScans(client: ServiceClient, offset: number, signal?: AbortSignal): Promise<ScanListEntry[]> {
  const { scans } = await client.listScans({ limit: ID_SEARCH_PAGE, offset }, signal);
  for (const scan of scans) listedScanDates.set(scan.id, scan.created_date);
  return scans;
}

export async function scanCreatedDate(client: ServiceClient, id: string): Promise<string | undefined> {
  if (!listedScanDates.has(id)) await listScans(client, 0).catch(() => undefined);
  return listedScanDates.get(id);
}

export function resolveScanId(client: ServiceClient, reference: string, signal?: AbortSignal): Promise<string> {
  return resolveJobId("scan", reference, async (offset) => (await listScans(client, offset, signal)).map((scan) => scan.id));
}

export function resolveEstimateId(client: ServiceClient, reference: string, signal?: AbortSignal): Promise<string> {
  return resolveJobId("estimate", reference, async (offset) => (await client.recentEstimates(ID_SEARCH_PAGE, offset, signal)).map((estimate) => estimate.id));
}

export interface RememberedJob {
  id: string;
  repository: string;
  commitSha: string;
  baseSha: string | null;
  scope: string[];
  teamId: string | null;
  createdAt?: number;
  accountId?: string;
  estimatedCostUsd?: number | null;
  estimatedCredits?: number | null;
  state?: EstimateState;
  scanId?: string;
  scanAttempt?: { key: string; accountId: string; guidance?: string };
  guidance?: string;
  guidanceFile?: string;
  guidanceCleared?: true;
}

type EstimateState = "pending" | "used" | "cancelled" | "closed";

const ESTIMATE_ID_PREFIX = "est_";
const REMEMBERED_JOBS = 50;
const IDEMPOTENCY_KEYS = "idempotencyKeys";
const SHORT_REFERENCE_LENGTH = 8;

function jobsPath(): string {
  return join(configDir(), "jobs.json");
}

function rememberedJobs(baseUrl: string): RememberedJob[] {
  try {
    const parsed = JSON.parse(readFileSync(jobsPath(), "utf-8")) as Record<string, unknown>;
    const entries = parsed?.[baseUrl];
    return Array.isArray(entries) ? (entries as RememberedJob[]).filter((entry) => typeof entry?.id === "string") : [];
  } catch {
    return [];
  }
}

function rememberedEstimates(baseUrl: string): RememberedJob[] {
  return rememberedJobs(baseUrl).filter((entry) => entry.id.startsWith(ESTIMATE_ID_PREFIX));
}

export function rememberEstimate(baseUrl: string, id: string, job: ResolvedJob, guidanceFile?: string): void {
  rememberJob(baseUrl, id, job, { state: "pending", ...(job.guidance ? { guidance: job.guidance, guidanceFile } : {}) });
}

export function rememberScan(baseUrl: string, id: string, job: ResolvedJob, known: { usd?: number | null; credits?: number | null; replayed: boolean }): void {
  rememberJob(baseUrl, id, job, {
    estimatedCostUsd: known.usd ?? null,
    estimatedCredits: known.credits ?? null,
    ...(known.replayed ? { createdAt: undefined } : {}),
  });
}

export function recallScan(baseUrl: string, id: string): RememberedJob | null {
  return rememberedJobs(baseUrl).find((entry) => entry.id === id) ?? null;
}

function updateJobsFile(change: (all: Record<string, unknown>) => void): boolean {
  try {
    let all: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(readFileSync(jobsPath(), "utf-8"));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) all = parsed as Record<string, unknown>;
    } catch {
      all = {};
    }
    change(all);
    for (const [service, entries] of Object.entries(all)) {
      if (Array.isArray(entries)) all[service] = entries.map((entry) => (entry && typeof entry === "object" ? withoutClosedGuidance(entry) : entry));
    }
    mkdirSync(configDir(), { recursive: true, mode: 0o700 });
    const partial = `${jobsPath()}.${process.pid}.tmp`;
    writeFileSync(partial, `${JSON.stringify(all, null, 2)}\n`, { mode: 0o600 });
    renameSync(partial, jobsPath());
    return true;
  } catch {
    return false;
  }
}

// Guidance is kept only while its estimate is pending. Every write also removes guidance an older client left on an estimate it closed.
function withoutClosedGuidance(entry: RememberedJob): RememberedJob {
  const attempt = entry.scanAttempt && typeof entry.scanAttempt === "object" ? entry.scanAttempt : undefined;
  if (entry.state === "pending" || (entry.guidance === undefined && entry.guidanceFile === undefined && attempt?.guidance === undefined)) return entry;
  const { guidance, guidanceFile, ...kept } = entry;
  if (attempt) {
    const { guidance: sent, ...rest } = attempt;
    kept.scanAttempt = rest;
  }
  return { ...kept, guidanceCleared: true };
}

// A recorded attempt's key is resent with what that attempt sent, not with the estimate's guidance or file.
function withAttemptGuidance(entry: RememberedJob): RememberedJob {
  if (!entry.scanAttempt) return entry;
  const { guidance, guidanceFile, ...kept } = entry;
  const sent = entry.scanAttempt.guidance;
  return sent === undefined ? kept : { ...kept, guidance: sent };
}

function writeJobs(baseUrl: string, change: (entries: RememberedJob[]) => RememberedJob[]): void {
  updateJobsFile((all) => {
    all[baseUrl] = change(rememberedJobs(baseUrl));
  });
}

function scanKeys(stored: unknown, baseUrl: string): string[] {
  const keys = (stored as Record<string, unknown> | null)?.[baseUrl];
  return Array.isArray(keys) ? keys.filter((key): key is string => typeof key === "string") : [];
}

export function knownIdempotencyKey(baseUrl: string, key: string): boolean {
  try {
    const all = JSON.parse(readFileSync(jobsPath(), "utf-8"));
    return scanKeys(all?.[IDEMPOTENCY_KEYS], baseUrl).includes(key);
  } catch {
    return false;
  }
}

export function rememberIdempotencyKey(baseUrl: string, key: string): void {
  storeScanAttempt(baseUrl, key);
}

function storeScanAttempt(baseUrl: string, key: string, estimateId?: string, accountId?: string, refused = false, guidance: string | null = null): boolean {
  return updateJobsFile((all) => {
    const stored = all[IDEMPOTENCY_KEYS];
    const byService = stored && typeof stored === "object" ? stored : {};
    const others = scanKeys(stored, baseUrl).filter((other) => other !== key);
    all[IDEMPOTENCY_KEYS] = { ...byService, [baseUrl]: refused ? others : [key, ...others].slice(0, REMEMBERED_JOBS) };
    const entries = all[baseUrl];
    if (!estimateId || !Array.isArray(entries)) return;
    const entry = entries.find((job) => job?.id === estimateId && job.state === "pending");
    if (!entry) return;
    if (!refused) entry.scanAttempt = { key, accountId, ...(guidance ? { guidance } : {}) };
    else if (entry.scanAttempt?.key === key) delete entry.scanAttempt;
  });
}

function rememberJob(baseUrl: string, id: string, job: ResolvedJob, extra: Partial<RememberedJob>): void {
  const entry: RememberedJob = {
    id,
    repository: job.repository.url,
    commitSha: job.commitSha,
    baseSha: job.baseSha,
    scope: job.scope,
    teamId: job.teamId,
    accountId: job.account.company.id,
    createdAt: Date.now(),
    ...extra,
  };
  writeJobs(baseUrl, (entries) => {
    const earlier = entries.find((other) => other.id === id)?.createdAt;
    return [typeof earlier === "number" ? { ...entry, createdAt: earlier } : entry, ...entries.filter((other) => other.id !== id)].slice(0, REMEMBERED_JOBS);
  });
}

function closeEstimate(baseUrl: string, id: string, state: EstimateState, scanId?: string): void {
  writeJobs(baseUrl, (entries) =>
    entries.map((entry) => {
      if (entry.id !== id || entry.state !== "pending") return entry;
      return { ...entry, state, ...(scanId ? { scanId } : {}) };
    }),
  );
}

export function markEstimateUsed(baseUrl: string, id: string, scanId: string): void {
  closeEstimate(baseUrl, id, "used", scanId);
}

function pendingEstimates(baseUrl: string): RememberedJob[] {
  return rememberedEstimates(baseUrl).filter((entry) => entry.state === "pending");
}

export function cancelPendingEstimate(baseUrl: string, reference?: string): { id: string | null; cancelled: boolean } {
  const wanted = reference?.trim();
  // Matched without validating the entry, so that an entry with corrupt fields (such as its stored guidance) can still be cleared.
  const remembered = wanted ? matchEstimate(baseUrl, wanted, `estimate ${wanted}`) : (pendingEstimates(baseUrl)[0] ?? null);
  if (wanted && !remembered) throw new ToolError("unknown_id", `No estimate created on this computer starts with ${wanted}.`);
  if (!remembered || remembered.state !== "pending") return { id: remembered?.id ?? null, cancelled: false };
  closeEstimate(baseUrl, remembered.id, "cancelled");
  if (pendingEstimates(baseUrl).some((entry) => entry.id === remembered.id)) {
    throw new ToolError("cancel_failed", `${jobsPath()} could not be written`);
  }
  return { id: remembered.id, cancelled: true };
}

function optionalString(value: unknown): boolean {
  return value === undefined || typeof value === "string";
}

function pendingReference(baseUrl: string, id: string): string {
  return estimateReference(baseUrl, id) ?? shortId(id);
}

export function storedGuidance(baseUrl: string, remembered: RememberedJob, cancel: string): string | undefined {
  const corrupt = () => invalid(`the guidance stored with pending estimate ${pendingReference(baseUrl, remembered.id)} on this computer is not valid, clear the estimate: ${cancel}`);
  if (!optionalString(remembered.guidance) || !optionalString(remembered.guidanceFile)) throw corrupt();
  try {
    return validateGuidance(remembered.guidance);
  } catch {
    throw corrupt();
  }
}

export interface PendingEstimate {
  remembered: RememberedJob;
  reference: string;
  status: Estimate["status"];
}

export async function findPendingEstimate(client: ServiceClient, except?: string): Promise<PendingEstimate | null> {
  for (const remembered of pendingEstimates(client.baseUrl)) {
    if (remembered.id === except) continue;
    let estimate: Estimate;
    try {
      estimate = await client.getEstimate(remembered.id);
    } catch (error) {
      if (!(error instanceof SecstantApiError) || error.status !== 404) throw error;
      continue;
    }
    if (estimate.status === "failed") {
      closeEstimate(client.baseUrl, remembered.id, "closed");
      continue;
    }
    return { remembered: withAttemptGuidance(remembered), reference: pendingReference(client.baseUrl, remembered.id), status: estimate.status };
  }
  return null;
}

function matchEstimate(baseUrl: string, reference: string, named: string): RememberedJob | null {
  const wanted = bareJobId(reference, ESTIMATE_ID_PREFIX);
  if (!wanted) return null;
  const matches = rememberedEstimates(baseUrl).filter((entry) => bareJobId(entry.id, ESTIMATE_ID_PREFIX).startsWith(wanted));
  if (matches.length > 1) {
    throw new ToolError("invalid_argument", `${named} matches ${matches.length} estimates created on this computer, give more of the id`);
  }
  return matches[0] ?? null;
}

export function recallEstimate(baseUrl: string, reference: string, named = `--estimate ${reference}`): RememberedJob | null {
  const found = matchEstimate(baseUrl, reference, named);
  const match = found && withAttemptGuidance(withoutClosedGuidance(found));
  if (
    !match || typeof match.repository !== "string" || !match.repository ||
    typeof match.commitSha !== "string" || !isObjectId(match.commitSha) ||
    (match.baseSha !== null && !BASE_SHA.test(match.baseSha)) ||
    !Array.isArray(match.scope) || !match.scope.every(path => typeof path === "string") ||
    (match.teamId !== null && typeof match.teamId !== "string") ||
    !optionalString(match.guidance) || !optionalString(match.guidanceFile)
  ) return null;
  return match;
}

export function estimateReference(baseUrl: string, id: string): string | null {
  const bare = bareJobId(id, ESTIMATE_ID_PREFIX);
  for (let length = SHORT_REFERENCE_LENGTH; length <= bare.length; length += 1) {
    const reference = bare.slice(0, length);
    const matches = rememberedEstimates(baseUrl).filter((entry) => bareJobId(entry.id, ESTIMATE_ID_PREFIX).startsWith(reference));
    if (matches.length === 1 && matches[0].id === id) return reference;
    if (matches.length === 0) return null;
  }
  return null;
}

type CountedFile = { path: string; tokens: number };

function requestOf(job: ResolvedJob, options: { estimateId?: string; buildEstimate?: boolean; countedFiles?: CountedFile[]; documentation?: string }): JobRequest {
  const label = repositoryLabel(job.repository);
  const counted = options.countedFiles;
  return {
    scope: {
      repositories: [
        {
          name: label,
          clone_url: job.repository.url,
          commit_sha: job.commitSha,
          ...(job.baseSha ? { base_commit_sha: job.baseSha } : {}),
          files: counted ?? scopeFiles(job.scope),
          ...(counted ? { scope_roots: scopeFiles(job.scope).map((file) => file.path) } : {}),
        },
      ],
      ...(job.token && !counted ? { access: { token: job.token } } : {}),
    },
    options: {
      ...(job.teamId ? { team_id: job.teamId } : {}),
      ...(options.estimateId ? { source_estimate_id: options.estimateId } : {}),
      description: `${label} @ ${job.commitSha.slice(0, 12)}`,
      ...(options.buildEstimate !== undefined ? { build_estimate: options.buildEstimate } : {}),
      ...(options.documentation ? { documentation: options.documentation } : {}),
    },
  };
}

function estimateRequest(job: ResolvedJob, countedFiles?: CountedFile[]): JobRequest {
  return requestOf(job, { buildEstimate: !countedFiles, countedFiles });
}

function scanRequest(job: ResolvedJob, estimateId?: string): JobRequest {
  return requestOf(job, { estimateId, documentation: job.guidance ?? undefined });
}

export async function buildJobRequest(
  client: ServiceClient,
  input: JobInput,
  kind: "estimate" | "scan",
  fetchFn: typeof fetch = fetch,
): Promise<JobRequest> {
  const job = await resolveJob(client, input, fetchFn);
  return kind === "estimate" ? estimateRequest(job) : scanRequest(job, input.estimateId);
}

function unknownOutcome(error: unknown): string | null {
  // Verification reads can fail before a write is sent.
  if ((error instanceof SecstantApiError || error instanceof SecstantConnectionError) && error.method === "GET") return null;
  if (error instanceof SecstantConnectionError) return `the service did not answer (${error.message})`;
  if (!(error instanceof SecstantApiError)) return null;
  if (error.status >= 200 && error.status < 300 && error.code === "invalid_json") return "the service returned a non-JSON receipt";
  if (error.status < 500) return null;
  return `the service failed (HTTP ${error.status}${error.code ? `, ${error.code}: ${error.message}` : ""})`;
}

export async function submitEstimate(client: ServiceClient, job: ResolvedJob, options: { deep?: boolean; deepOption?: string; signal?: AbortSignal } = {}): Promise<JobAccepted> {
  const countedFiles = options.deep === true || job.baseSha !== null
    ? undefined
    : await collectEstimationFiles(job.repository, job.commitSha, job.scope, job.token, options.deepOption);
  let outcome = "the service returned a receipt without a full estimate ID";
  try {
    const receipt = await client.createEstimate(estimateRequest(job, countedFiles), undefined, options.signal);
    const id = fullJobId(receipt?.id, "est_");
    if (id) return { ...receipt, id };
  } catch (error) {
    const reason = unknownOutcome(error);
    if (!reason) throw error;
    outcome = reason;
  }
  throw new ToolError("submission_unknown", `${outcome} after the estimate was sent and it may have been created, check the estimate list before creating another`);
}

export async function estimateForScan(
  client: ServiceClient,
  id: string,
  { submitted, recover, signal }: { submitted: boolean; recover?: boolean; signal?: AbortSignal },
): Promise<{ estimate: Estimate | null; unfinished: boolean }> {
  let estimate: Estimate;
  try {
    estimate = await client.getEstimate(id, { signal });
  } catch (error) {
    signal?.throwIfAborted();
    if (submitted || recover) return { estimate: null, unfinished: false };
    throw error;
  }
  if (!submitted && estimate.status === "failed") {
    throw new ToolError(
      estimate.error?.code ?? "estimation_failed",
      `estimate ${shortId(id)} failed, nothing was submitted or charged: ${estimate.error ? jobFailureSentence(estimate.error) : "no reason was given"}`,
    );
  }
  return { estimate, unfinished: !submitted && estimate.status !== "completed" };
}

export async function submitScan(
  client: ServiceClient,
  job: ResolvedJob,
  estimateId: string | undefined,
  idempotencyKey: string,
  retryHint: string,
  signal?: AbortSignal,
  scanArguments?: Record<string, unknown>,
): Promise<JobAccepted> {
  const request = scanRequest(job, estimateId);
  signal?.throwIfAborted();
  let attempted = false;
  let wasKnown = false;
  let accountId: string | undefined;
  // A credential check can stop the first POST. Record its key only at dispatch.
  const beforeSend = () => {
    if (attempted) return;
    const estimate = estimateId ? recallEstimate(client.baseUrl, estimateId) : null;
    if (estimate?.accountId && estimate.accountId !== job.account.company.id) {
      throw new ToolError("account_mismatch", "Switch back to the account that created this estimate before submitting the scan.");
    }
    const previous = estimate?.scanAttempt;
    if (estimate?.state === "pending" && previous && previous.key !== idempotencyKey) {
      throw new ToolError("pending_estimate", `This estimate already has a scan submission. Retry it with idempotency key ${previous.key}.`);
    }
    if (previous?.key === idempotencyKey && previous.accountId !== job.account.company.id) {
      throw new ToolError("account_mismatch", "This scan was submitted under a different account. Switch back before retrying.");
    }
    wasKnown = previous?.key === idempotencyKey || knownIdempotencyKey(client.baseUrl, idempotencyKey);
    accountId = estimate ? job.account.company.id : undefined;
    const saved = storeScanAttempt(client.baseUrl, idempotencyKey, estimateId, accountId, false, job.guidance);
    if (!saved && estimate?.state === "pending") {
      throw new ToolError("config_write_failed", "Could not save the retry key for this estimate. The scan has not been sent.");
    }
    attempted = true;
  };
  let outcome = "the service returned a receipt without a full scan ID";
  try {
    const receipt = await client.createScan(request, idempotencyKey, signal, beforeSend);
    const id = fullJobId(receipt?.id, "scan_");
    if (id) return { ...receipt, id };
  } catch (error) {
    // A refused retry cannot settle an earlier attempt whose receipt may have been lost.
    if (attempted && !wasKnown && error instanceof SecstantApiError && error.status >= 400 && error.status < 500 && error.status !== 408) {
      storeScanAttempt(client.baseUrl, idempotencyKey, estimateId, accountId, true);
    }
    const reason = unknownOutcome(error);
    if (!reason) throw error;
    outcome = reason;
  }
  throw new ToolError("submission_unknown", `${outcome} after the scan was sent and it may have been started, ${retryHint}`, null, {
    idempotency_key: idempotencyKey,
    ...(scanArguments ? { scan_arguments: scanArguments } : {}),
  });
}

export function scanSeconds(accepted: JobAccepted, estimate: Estimate | null): number {
  const estimated = accepted.replayed === true ? null : estimate?.estimated_scan_seconds;
  return estimated ?? accepted.estimated_completion_seconds ?? SCAN_MINIMUM_SECONDS;
}

export function scanSettled(scan: Scan): boolean {
  return scan.status === "failed" || (scan.status === "completed" && Array.isArray(scan.findings));
}

// Held for a decision on its revised estimate, with no answer queued: nothing changes
// until someone answers, so a wait ends here.
export function scanHeld(scan: Scan): boolean {
  return scan.status === "awaiting_approval" && scan.requote?.answer_pending !== true;
}

export type RequoteAnswerResult =
  // The service queued the answer.
  | { outcome: "queued"; scan: Scan }
  // The service refused it and the scan is as it was read afterwards.
  | { outcome: "refused"; scan: Scan; reason: string }
  // The outcome of the request is unknown, or an answer was queued first. The scan read
  // afterwards does not say which answer is queued or by whom.
  | { outcome: "unconfirmed"; scan: Scan; reason: string };

const REQUOTE_REFUSALS = new Set(["estimate_cost_limit", "requote_price_unavailable"]);

export async function sendRequoteAnswer(client: ServiceClient, id: string, answer: RequoteAnswer): Promise<RequoteAnswerResult> {
  let outcome: "refused" | "unconfirmed" = "unconfirmed";
  let reason = "the service returned a receipt without the scan";
  let cause: unknown = null;
  try {
    const scan = await client.answerRequote(id, answer);
    if (scan && typeof scan === "object" && typeof scan.status === "string") return { outcome: "queued", scan };
  } catch (error) {
    cause = error;
    const api = error instanceof SecstantApiError ? error : null;
    if (api?.status === 422 && REQUOTE_REFUSALS.has(api.code ?? "")) {
      outcome = "refused";
      reason = errorBody(error).message;
    } else if (api?.status === 409 && api.code === "not_awaiting_approval") {
      reason = "the service did not take the answer: the scan was no longer waiting for one, or an answer was already queued";
    } else {
      const unknown = unknownOutcome(error);
      if (!unknown) throw error;
      reason = `${unknown} after the answer was sent`;
    }
  }
  try {
    return { outcome, scan: await client.getScan(id), reason };
  } catch (error) {
    if (outcome === "refused") throw cause;
    throw new ToolError("answer_unknown", `${reason}, and the scan could not be read afterwards (${errorText(error)}). Read the scan before answering again`, null, { scan_id: id });
  }
}

function estimateSettled(estimate: Estimate): boolean {
  return estimate.status === "completed" || estimate.status === "failed";
}

interface WaitOptions<T> {
  signal?: AbortSignal;
  onPoll?: (value: T) => void;
  onOutage?: (error: unknown) => void;
  onRateLimit?: (retryAt: number) => void;
  pollMs?: number;
}

export function retryableWaitError(error: unknown): boolean {
  if (error instanceof SecstantConnectionError) return true;
  if (error instanceof ToolError && error.code === "invalid_job_status") return true;
  if (error instanceof SecstantApiError) return error.status >= 500 || error.status === 429 || (error.status === 200 && error.code === "invalid_json");
  return error instanceof SignInError && error.code === "credentials_unreadable";
}

async function poll<T extends { status: string }>(read: () => Promise<T>, statuses: readonly T["status"][], settled: (value: T) => boolean, options: WaitOptions<T>): Promise<T> {
  const pollMs = options.pollMs ?? POLL_MS;
  let failingSince: number | null = null;
  for (;;) {
    let waitMs = pollMs;
    try {
      const value = await read();
      if (!statuses.includes(value?.status)) throw new ToolError("invalid_job_status", "the service returned a missing or unrecognized job status");
      failingSince = null;
      if (settled(value)) return value;
      options.onPoll?.(value);
    } catch (error) {
      if (options.signal?.aborted || !retryableWaitError(error)) throw error;
      const now = Date.now();
      if (error instanceof SecstantApiError && error.status === 429 && error.retryAt !== null) {
        waitMs = Math.max(waitMs, error.retryAt - now);
        options.onRateLimit?.(error.retryAt);
      }
      if (now - (failingSince ?? now) + waitMs > WAIT_OUTAGE_LIMIT_MS) throw error;
      if (failingSince === null) {
        failingSince = now;
        options.onOutage?.(error);
      }
    }
    await delay(waitMs, options.signal);
  }
}

export function waitForScan(client: ServiceClient, id: string, options: WaitOptions<Scan> = {}): Promise<Scan> {
  return poll(
    () => client.getScan(id, { signal: options.signal }),
    ["pending", "processing", "queued", "running", "awaiting_approval", "completed", "failed"],
    (scan) => scanSettled(scan) || scanHeld(scan),
    options,
  );
}

export function waitForEstimate(client: ServiceClient, id: string, options: WaitOptions<Estimate> = {}): Promise<Estimate> {
  return poll(() => client.getEstimate(id, { signal: options.signal }), ["processing", "completed", "failed"], estimateSettled, options);
}
