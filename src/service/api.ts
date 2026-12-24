import { randomUUID } from "node:crypto";
import { ToolError, registerErrorMapper, type ErrorMapper } from "../kernel/errors";
import { HttpTransport, SecstantApiError, type RequestOptions } from "../kernel/http";
import { formatDuration, formatUsd, renderKeyValues } from "../kernel/output";
import type { SignedInUser } from "./credentials";
import { repositoryNamesOf, targetAccessHint } from "./github-token";

type AccountRole = "admin" | "member";

interface AccountCredits {
  unitCents: number;
  plan: string;
  monthlyCredits: number;
  availableCredits: number;
  estimateRequired: boolean;
}

export interface AccountResponse {
  user: { workosUserId: string; email: string | null; displayName: string | null };
  company: {
    id: string;
    workosOrganisationId: string;
    name: string;
    portalUrl: string;
    billingUrl: string;
    accountRole: AccountRole;
    permissions: string[];
    scanEstimateCostLimitUsd: number | null;
    credits?: AccountCredits | null;
  };
}

export interface Team {
  id: string;
  kind: string;
  name: string;
  parentId: string | null;
  member: boolean;
}

interface JobRepository {
  name: string;
  clone_url: string | null;
  commit_sha: string | null;
  base_commit_sha?: string | null;
}

interface JobError {
  code: string;
  message: string;
  details?: unknown;
  action?: string;
}

interface JobInitiator {
  user_id: string | null;
  apikey_id: string | null;
}

export interface JobAccepted {
  id: string;
  estimated_completion_seconds?: number;
  team_id?: string | null;
  replayed?: boolean;
}

export interface JobRequest {
  scope: {
    repositories: {
      name: string;
      clone_url: string;
      commit_sha: string;
      base_commit_sha?: string;
      files: { path: string; tokens?: number }[];
      scope_roots?: string[];
    }[];
    access?: { token: string };
  };
  options: {
    team_id?: string;
    source_estimate_id?: string;
    description: string;
    build_estimate?: boolean;
    documentation?: string;
  };
}

type EstimateStatus = "processing" | "completed" | "failed";

export interface Estimate {
  id: string;
  status: EstimateStatus;
  estimated_completion_seconds?: number;
  estimated_cost_usd?: number | null;
  estimated_credits?: number | null;
  estimated_scan_seconds?: number | null;
  scope_summary?: { files_analyzed?: number };
  notes?: unknown;
  error?: JobError;
  team_id?: string | null;
  initiated_by?: JobInitiator;
}

export interface LatestEstimate {
  id: string;
  status: EstimateStatus;
  description?: string | null;
  created_date?: string | null;
}

type ScanStatus = "pending" | "processing" | "queued" | "running" | "awaiting_approval" | "completed" | "failed";

// The revised estimate of a scan held for the customer's decision, as the service sends it.
// It stays on the scan after the decision. Output shows it through ./requote, never as is.
export interface Requote {
  state?: string | null;
  outcome?: string | null;
  original_usd?: number | null;
  deep_usd?: number | null;
  deep_credits?: number | null;
  estimate_cost_limit_usd?: number | null;
  requested_at?: string | null;
  decided_at?: string | null;
  answer_pending?: boolean;
  notice?: string | null;
}

export type RequoteAnswer = "accept" | "decline";

interface ScanFindingDetail {
  file_path: string;
  snippet?: string | null;
  explanation?: string | null;
  fix?: string | null;
}

export interface ScanFinding {
  title: string;
  description: string;
  severity: string;
  confidence?: string | null;
  recommendation?: string | null;
  details: ScanFindingDetail[];
}

export interface Scan {
  id: string;
  status: ScanStatus;
  estimated_completion_seconds?: number;
  summary?: unknown;
  notes?: unknown;
  cost_usd?: number | null;
  credits?: number | null;
  repositories?: JobRepository[];
  findings?: ScanFinding[];
  error?: JobError;
  team_id?: string | null;
  initiated_by?: JobInitiator;
  requote?: Requote;
}

export interface ScanListEntry {
  id: string;
  status: ScanStatus;
  completed: boolean;
  description: string | null;
  created_date: string;
  cost_usd: number | null;
  credits?: number | null;
  team_id: string | null;
  initiated_by: JobInitiator;
  repositories?: JobRepository[];
  requote?: Requote;
}

export interface ScanList {
  scans: ScanListEntry[];
  limit: number;
  offset: number;
}

interface Paging {
  limit?: number;
  offset?: number;
  status?: string;
}

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type Rating = Exclude<Severity, "critical">;
export type Validity = "valid" | "partially_valid" | "invalid";
export type TrustBoundary = "trusted" | "semi_trusted" | "untrusted";

export interface Me {
  workosUserId: string;
  staff: boolean;
  poc?: boolean;
}

export interface PocScanFinding {
  finding_id: string;
  canonical_id: string | null;
  title: string;
  severity: string;
  confidence: string | null;
  root_cause: string | null;
  impact: string | null;
  attack_scenario: string | null;
  recommendation: string | null;
  code_references: { file: string; line: number | null; snippet: string | null }[];
  affected_functions: string[] | null;
  vuln_classes: string[] | null;
  entry_path: unknown;
  entry_trust: unknown;
  enabling_flags: unknown;
  fork_gate: unknown;
}

export interface PocScanFindings {
  scan_id: string;
  status: string;
  organisation: { id: string; name: string };
  repository: { name: string; clone_url: string; commit_sha: string };
  guidance: string | null;
  findings: PocScanFinding[];
}

export type PocSource =
  | { kind: "issue"; repository: string; number: number }
  | { kind: "scan_finding"; scan_id: string; finding_id: string; canonical_id: string | null };

export interface PocCodeReference {
  file: string;
  symbol: string | null;
  line: number | null;
  snippet: string | null;
  in_target: boolean;
}

export interface PocTriage {
  validity: Validity;
  impact: Rating;
  likelihood: Rating;
  severity: Severity;
  rating_source: "labels" | "triage" | "user";
  entry_point: string;
  trust_boundary: TrustBoundary;
  trust_boundary_source: "threat_model" | "user";
  user_answer: string | null;
  rationale: string;
  impact_rationale: string;
  likelihood_rationale: string;
  requirements: string[];
}

export type PocLanguage = "rust" | "go" | "typescript" | "python" | "solidity";

export interface PocFindingRequest {
  finding_key: string;
  language?: PocLanguage;
  source: PocSource;
  title: string;
  body: string;
  code_references: PocCodeReference[];
  details: Record<string, unknown> | null;
  triage: PocTriage;
}

export type PocFormat = "rust-patch-v1" | "patch-v2";

export interface PocJobRequest {
  format: PocFormat;
  target: {
    label: string;
    repository: { clone_url: string };
    commit_sha: string;
    access: { token: string | null };
  };
  threat_model: {
    source: { repository: string; commit_sha: string };
    documents: { name: string; text: string }[];
  };
  triage: { origin: "client"; min_severity: Severity };
  findings: PocFindingRequest[];
  description: string;
}

export interface PocJobAccepted {
  id: string;
  status: string;
  finding_count: number;
  instances: number;
  replayed: boolean;
}

export type PocCounts = Record<"confirmed" | "not_reproduced" | "inconclusive" | "dismissed" | "failed_review" | "error" | "cancelled" | "pending" | "running", number>;

export interface PocJobListEntry {
  id: string;
  status: string;
  created_date: string;
  target: { label: string; repository: string; commit_sha: string };
  finding_count: number;
  counts: PocCounts;
  created_by: { user_id: string };
}

export interface PocJobList {
  poc_jobs: PocJobListEntry[];
  limit: number;
  offset: number;
}

export interface PocJobFinding {
  finding_key: string;
  source: PocSource;
  title: string;
  status: string;
  severity: string;
  verdict_reason: string | null;
  error: JobError | null;
  files: string[];
}

export interface PocJob {
  id: string;
  status: string;
  format: string;
  target: { label: string; repository: string; clone_url: string; commit_sha: string };
  model: { harness: string; provider: string; model: string } | null;
  created_date: string;
  completed_date: string | null;
  estimated_completion_seconds: number | null;
  instances: number;
  created_by: { user_id: string };
  counts: PocCounts;
  cost_usd: number | null;
  error: JobError | null;
  findings: PocJobFinding[];
}

export interface PocFindingFile {
  name: string;
  sha256: string;
  bytes: number;
  text: string;
}

export interface PocFindingResult {
  finding_key: string;
  source: PocSource;
  title: string;
  status: string;
  verdict_reason: string | null;
  triage: PocTriage | null;
  poc: Record<string, unknown> | null;
  issue: Record<string, unknown> | null;
  files: PocFindingFile[];
}

export const POC_JOB_STATUSES_DONE: ReadonlySet<string> = new Set(["completed", "failed", "cancelled"]);

const BASE = "/portal/v1";

const POC = `${BASE}/poc`;

const SERVICE_PATH = "/portal/v1";

function segment(value: string): string {
  return encodeURIComponent(value);
}

export function newIdempotencyKey(): string {
  return randomUUID();
}

interface CostFields {
  estimated_cost_usd?: number | null;
  estimated_credits?: number | null;
  cost_usd?: number | null;
  credits?: number | null;
}

function creditBilled<T extends CostFields>(job: T): T {
  if (!job || typeof job !== "object") return job;
  return {
    ...job,
    ...(typeof job.estimated_credits === "number" ? { estimated_cost_usd: null } : {}),
    ...(typeof job.credits === "number" ? { cost_usd: null } : {}),
  };
}

export class ServiceClient {
  readonly transport: HttpTransport;

  constructor(transport: HttpTransport) {
    this.transport = transport;
  }

  get baseUrl(): string {
    return this.transport.baseUrl;
  }

  account(options: RequestOptions = {}): Promise<AccountResponse> {
    return this.transport.get<AccountResponse>(`${BASE}/company`, options);
  }

  async bindAccount(signal?: AbortSignal): Promise<{ account: AccountResponse; client: ServiceClient }> {
    let expectedId: string | undefined;
    let verifiedBearer: string | null;
    const path = `${BASE}/company`;
    const transport = this.transport.withCredentialCheck(async (bearer, get) => {
      // Only the initial account GET can run until bindAccount returns. A successful auth retry
      // replaces the bearer from the rejected attempt.
      if (expectedId === undefined) {
        verifiedBearer = bearer;
        return;
      }
      if (bearer === verifiedBearer) return;
      const response = await get(path);
      if (response.status === 401) return response;
      if (!response.ok) await this.transport.raise("GET", path, response);
      const current = await this.transport.parse<AccountResponse>("GET", path, response);
      if (current?.company?.id !== expectedId) {
        throw new ToolError("account_mismatch", "The signed-in account changed during this job. Switch back to the original account before retrying.");
      }
      verifiedBearer = bearer;
    });
    const client = new ServiceClient(transport);
    const account = await client.account({ signal });
    expectedId = account?.company?.id;
    if (!expectedId?.trim()) throw new ToolError("missing_account_id", "The service did not identify the account for this job.");
    return { account, client };
  }

  async teams(signal?: AbortSignal): Promise<Team[]> {
    return (await this.transport.get<{ units: Team[] }>(`${BASE}/company/units`, { signal })).units;
  }

  private submit(path: string, body: JobRequest, idempotencyKey: string, signal?: AbortSignal, beforeSend?: () => void): Promise<JobAccepted> {
    return this.transport.post<JobAccepted>(path, body, { headers: { "Idempotency-Key": idempotencyKey }, signal, beforeSend });
  }

  createEstimate(body: JobRequest, idempotencyKey: string = newIdempotencyKey(), signal?: AbortSignal): Promise<JobAccepted> {
    return this.submit(`${BASE}/company/estimates`, body, idempotencyKey, signal);
  }

  async recentEstimates(limit: number, offset = 0, signal?: AbortSignal): Promise<LatestEstimate[]> {
    const page = await this.transport.get<{ estimates?: LatestEstimate[] }>(`${BASE}/company/estimates`, { query: { limit, offset }, signal });
    return page.estimates ?? [];
  }

  async latestEstimate(): Promise<LatestEstimate | null> {
    return (await this.recentEstimates(1))[0] ?? null;
  }

  async getEstimate(id: string, options: RequestOptions = {}): Promise<Estimate> {
    return creditBilled(await this.transport.get<Estimate>(`${BASE}/company/estimates/${segment(id)}`, options));
  }

  createScan(body: JobRequest, idempotencyKey: string = newIdempotencyKey(), signal?: AbortSignal, beforeSend?: () => void): Promise<JobAccepted> {
    return this.submit(`${BASE}/company/scans`, body, idempotencyKey, signal, beforeSend);
  }

  async listScans(paging: Paging = {}, signal?: AbortSignal): Promise<ScanList> {
    const list = await this.transport.get<ScanList>(`${BASE}/company/scans`, {
      query: { limit: paging.limit, offset: paging.offset, status: paging.status },
      signal,
    });
    return Array.isArray(list?.scans) ? { ...list, scans: list.scans.map(creditBilled) } : list;
  }

  async getScan(id: string, options: RequestOptions = {}): Promise<Scan> {
    return creditBilled(await this.transport.get<Scan>(`${BASE}/company/scans/${segment(id)}`, options));
  }

  // The service only queues the answer. It takes no idempotency key and is never resent,
  // and no caller signal reaches it: an abort after dispatch would leave the outcome unknown.
  async answerRequote(id: string, answer: RequoteAnswer): Promise<Scan> {
    return creditBilled(await this.transport.post<Scan>(`${BASE}/company/scans/${segment(id)}/requote/${answer}`));
  }
  me(signal?: AbortSignal): Promise<Me> {
    return this.transport.get<Me>(`${BASE}/me`, { signal });
  }

  pocScanFindings(scanId: string, signal?: AbortSignal): Promise<PocScanFindings> {
    return this.transport.get<PocScanFindings>(`${POC}/scans/${segment(scanId)}/findings`, { signal });
  }

  createPocJob(body: PocJobRequest, idempotencyKey: string, signal?: AbortSignal): Promise<PocJobAccepted> {
    return this.transport.post<PocJobAccepted>(`${POC}/jobs`, body, { headers: { "Idempotency-Key": idempotencyKey }, signal });
  }

  listPocJobs(query: { createdBy: "me" | "any"; repository?: string; limit?: number; offset?: number }, signal?: AbortSignal): Promise<PocJobList> {
    return this.transport.get<PocJobList>(`${POC}/jobs`, {
      query: { created_by: query.createdBy, repository: query.repository, limit: query.limit, offset: query.offset },
      signal,
    });
  }

  getPocJob(id: string, options: RequestOptions = {}): Promise<PocJob> {
    return this.transport.get<PocJob>(`${POC}/jobs/${segment(id)}`, options);
  }

  getPocFinding(id: string, findingKey: string, signal?: AbortSignal): Promise<PocFindingResult> {
    return this.transport.get<PocFindingResult>(`${POC}/jobs/${segment(id)}/findings/${segment(findingKey)}`, { signal });
  }

  cancelPocJob(id: string): Promise<{ id: string; status: string }> {
    return this.transport.post<{ id: string; status: string }>(`${POC}/jobs/${segment(id)}/cancel`);
  }
}

function errorRecord(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== "object") return {};
  const nested = (body as Record<string, unknown>).error;
  return nested && typeof nested === "object" && !Array.isArray(nested) ? (nested as Record<string, unknown>) : (body as Record<string, unknown>);
}

function spendLimitMessage(tier: unknown): string {
  if (tier === "account") return "The account's monthly spend limit is reached. Ask an account admin to raise it.";
  if (tier === "person") return "Your monthly spend limit is reached. Ask an account admin to raise it.";
  if (tier === "team") return "Your team's monthly spend limit is reached. Ask an account admin to raise it.";
  return "A monthly spend limit is reached. Ask an account admin to raise it.";
}

function costLimitMessage(serviceMessage: string): string {
  const limit = /\$\d+(?:\.\d+)?/.exec(serviceMessage)?.[0];
  return `The estimated cost is over the account's scan cost limit${limit ? ` of ${limit}` : ""}, choose a smaller scope.`;
}

function serviceFailureMessage(error: SecstantApiError): string | null {
  const record = errorRecord(error.body);
  switch (error.code) {
    case "forbidden":
      return "Your role does not allow this. Ask an account admin.";
    case "no_company":
      return "This sign-in has no Secstant account. Sign in again and choose another organisation.";
    case "rate_limit_exceeded":
      return error.retryAfterSeconds !== null
        ? `Rate limit reached. Try again in ${formatDuration(error.retryAfterSeconds * 1000)}.`
        : "Rate limit reached. Wait for the running scan or estimate to finish.";
    case "insufficient_credits":
      return "Not enough credits to start the scan. Ask an account admin to top up.";
    case "spend_limit_exceeded":
      return spendLimitMessage(record.tier);
    case "estimate_required":
      return "This scan needs a completed estimate first.";
    case "estimate_scope_mismatch":
      return "The scan does not match its estimate. Use the estimate's commit, base and scope, or create a new estimate.";
    case "estimate_cost_limit":
      // The service states the limit in USD, which a credit-billed account must not see.
      return error.path.includes("/requote/")
        ? "The revised estimate is not below the account's scan cost limit, so it cannot be accepted. Decline the scan, or ask an account admin to raise the limit."
        : costLimitMessage(error.message);
    case "not_awaiting_approval":
      return "The scan is not waiting for a decision on a revised estimate, or an answer is already queued.";
    case "requote_price_unavailable":
      return "The revised price is not available. Wait and try again, or decline the scan.";
    case "not_open_yet":
      return "Secstant is not open for this account yet. Contact Sigma Prime.";
    case "organisation_not_mapped":
      return "This account is not linked to Secstant. Contact Sigma Prime.";
    case "portal_unavailable":
      return "The Sigma Prime Portal is not responding. Try again shortly.";
    case "team_required":
      return "Name one of your teams for this scan.";
    case "invalid_team":
      return "That team is not one of yours.";
    case "job_not_found":
      return "No scan or estimate with this id.";
    default:
      return null;
  }
}

function pocFailureMessage(error: SecstantApiError): string | null {
  const details = (errorRecord(error.body).details ?? {}) as Record<string, unknown>;
  switch (error.code) {
    case "not_found":
      return "Not found. PoC commands need a sign-in with PoC access, and the service may not offer them yet.";
    case "portal_unavailable":
      return "The Sigma Prime Portal is not responding, so PoC access could not be checked. Try again shortly.";
    case "scan_not_found":
      return "The scan is not in the signed-in account or does not exist.";
    case "scan_not_completed":
      return "The scan has not completed.";
    case "multi_repository_scan":
      return "The scan covers several repositories. PoC jobs take a scan of one repository.";
    case "job_not_found":
      return "No PoC job with this id.";
    case "finding_not_found":
      return "The PoC job has no finding with this key.";
    case "finding_not_ready":
      return "The finding has no result yet.";
    case "poc_job_finished":
      return "The PoC job has already finished.";
    case "poc_not_configured":
      return "The service is not set up for PoC jobs.";
    case "payload_too_large":
      return `The request is ${String(details.bytes ?? "too many")} bytes and the service accepts at most ${String(details.limit_bytes ?? "fewer")}. Select fewer findings.`;
    case "duplicate_finding_key":
      return `Finding keys appear more than once: ${Array.isArray(details.finding_keys) ? details.finding_keys.join(", ") : "unknown"}.`;
    case "idempotency_conflict":
      return "This idempotency key was used for a different request.";
    case "invalid_request":
      return `The service refused the request${typeof details.field === "string" ? ` at ${details.field}` : ""}: ${error.message}`;
    case "invalid_threat_model":
      return `The service refused the threat model: ${error.message}`;
    default:
      return null;
  }
}

const serviceErrorMapper: ErrorMapper = (error) => {
  if (!(error instanceof SecstantApiError) || !error.path.startsWith(SERVICE_PATH)) return null;
  const message = error.path.startsWith(`${POC}/`) || error.path === `${BASE}/me` ? pocFailureMessage(error) ?? serviceFailureMessage(error) : serviceFailureMessage(error);
  return message ? { status: error.status, code: error.code, message } : null;
};

registerErrorMapper(serviceErrorMapper);

function jobFailureAction(code: string, repositories: readonly string[] = []): string | null {
  switch (code) {
    case "repository_not_accessible":
      return `The service could not read the repository. A private repository needs a GitHub token. ${targetAccessHint(repositoryNamesOf(repositories), { scope: "this scan or estimate" })}`;
    case "invalid_ref":
      return "The branch, tag or commit was not found.";
    case "estimation_failed":
      return "The estimate failed. Create it again.";
    case "scan_failed":
      return "The scan failed. Start it again.";
    case "unsupported_language":
      return "The language of this code is not supported. Choose another scope.";
    case "base_not_ancestor":
      return "The base is not an ancestor of the scanned commit.";
    case "cost_limit_exceeded":
      return "The scan is over the account's scan cost limit. Choose a smaller scope.";
    case "insufficient_credits":
      return "The account's credits do not cover the scan. Ask an account admin to top up.";
    case "estimate_not_accepted":
      return "The revised estimate was not accepted: it was declined, or the account's balance did not cover it. The scan stopped without a charge.";
    case "scan_resume_failed":
      return "The scan could not be resumed after its revised estimate was decided. Start it again.";
    default:
      return null;
  }
}

export function withFailureAction<T extends { error?: JobError; repositories?: readonly JobRepository[] }>(job: T, repositories?: readonly (string | null | undefined)[]): T {
  if (!job.error) return job;
  const action = jobFailureAction(job.error.code, (repositories ?? job.repositories?.map((entry) => entry.clone_url) ?? []).filter((entry): entry is string => typeof entry === "string"));
  return action ? { ...job, error: { ...job.error, action } } : job;
}

export function jobFailureSentence(error: JobError, repositories: readonly string[] = []): string {
  const action = error.action ?? jobFailureAction(error.code, repositories);
  const detail = error.message?.trim();
  if (!action) return detail || "it failed";
  return detail && detail !== action ? `${action} Service message: ${detail}` : action;
}

export function jobFailureText(error: JobError, repositories: readonly string[] = []): string {
  return `${jobFailureSentence(error, repositories)} (${error.code})`;
}

function identity(account: AccountResponse, signedIn: SignedInUser | null): { id: string; email: string | null; name: string | null } {
  const { user } = account;
  const same = signedIn?.id === user.workosUserId ? signedIn : null;
  return { id: user.workosUserId, email: user.email ?? same?.email ?? null, name: user.displayName ?? same?.name ?? null };
}

export function accountSummary(
  service: string,
  account: AccountResponse,
  teams: readonly Team[],
  signedIn: SignedInUser | null,
): Record<string, unknown> {
  const { company } = account;
  return {
    service,
    user: identity(account, signedIn),
    account: { id: company.id, name: company.name, role: company.accountRole, portal_url: company.portalUrl },
    permissions: company.permissions,
    credits: company.credits
      ? {
          plan: company.credits.plan,
          available: company.credits.availableCredits,
          monthly: company.credits.monthlyCredits,
          estimate_required: company.credits.estimateRequired,
        }
      : null,
    estimate_cost_limit_usd: company.scanEstimateCostLimitUsd,
    teams: teams.map((team) => ({ id: team.id, name: team.name, member: team.member })),
  };
}

export function costText(usd: number | null | undefined, credits: number | null | undefined): string {
  if (typeof credits === "number") return `${credits} credit${credits === 1 ? "" : "s"}`;
  return typeof usd === "number" ? formatUsd(usd) : "-";
}

export function billingEntry(company: AccountResponse["company"]): readonly ["credits" | "billing", string] {
  const { credits, scanEstimateCostLimitUsd: limit } = company;
  if (credits) return ["credits", `${credits.plan} plan, ${credits.availableCredits} credit${credits.availableCredits === 1 ? "" : "s"} available`];
  return ["billing", limit != null ? `charged in USD, scan cost limit ${formatUsd(limit)}` : "charged in USD"];
}

export function accountText(service: string, account: AccountResponse, teams: readonly Team[], signedIn: SignedInUser | null): string {
  const { company } = account;
  const user = identity(account, signedIn);
  return renderKeyValues([
    ["user", [user.email ?? user.id, user.name ? `(${user.name})` : ""].filter(Boolean).join(" ")],
    ["account", `${company.name} (${company.accountRole})`],
    billingEntry(company),
    ["teams", teams.filter((team) => team.member).map((team) => team.name).join(", ") || "none"],
    ["service", service],
  ]);
}

export function withTargetAccessHint<T extends { code: string; message: string }>(error: T, repository: string): T {
  return error.code === "repository_not_accessible" ? { ...error, message: `${error.message} ${targetAccessHint(repositoryNamesOf([repository]))}` } : error;
}
