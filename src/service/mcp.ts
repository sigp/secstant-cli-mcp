import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { SecstantApiError } from "../kernel/http";
import { errorBody, ToolError } from "../kernel/errors";
import { cliVersion, type CommandInput } from "../kernel/framework";
import { McpSessionBase, SIGN_IN_WAIT_MS } from "../kernel/mcp";
import { accountSummary, newIdempotencyKey, withFailureAction, type Estimate, type Scan, type ServiceClient } from "./api";
import { AuthRegistry } from "./auth";
import { ServiceContext, signInConfigFrom, signInLines } from "./context";
import { SignInError } from "./credentials";
import { completedScan, findingByNumber, findingFiles, numberedFindings, selectFindings, severityCounts } from "./findings";
import { isObjectId, repositoryLabel } from "./github";
import {
  ESTIMATE_TYPICAL_SECONDS,
  SCAN_MINIMUM_SECONDS,
  cancelPendingEstimate,
  estimateReasonText,
  estimateRequirement,
  findPendingEstimate,
  knownIdempotencyKey,
  markEstimateUsed,
  recallEstimate,
  rememberEstimate,
  resolveEstimateId,
  prepareJob,
  resolveScanId,
  retryableWaitError,
  scanSeconds,
  submitEstimate,
  submitScan,
  validateIdempotencyKey,
  waitForEstimate,
  waitForScan,
  type JobInput,
  type ResolvedJob,
} from "./jobs";
import { requireMinimumVersion } from "./update";

type JobHandle = { kind: "scan" | "estimate"; id: string };

interface JobArguments {
  repository: string;
  ref?: string;
  scope?: string[];
  base?: string;
  base_last_scan?: boolean;
  team?: string;
}

const FINDINGS_PAGE = 5;
const MAX_FINDINGS_PAGE = 100;

const COST_DECISION =
  "tell the user that starting the scan is charged to their account and how much the estimate says it costs, and let the user decide whether to start or cancel.";

export const SERVICE_MCP_INSTRUCTIONS = [
  "Secstant scans GitHub repositories for security vulnerabilities through the Secstant service, under the user's Sigma Prime account. A scan is charged to the account.",
  "Flow: secstant_account (credits, cost limit, teams) -> secstant_scan_start -> secstant_wait -> secstant_scan_get.",
  "When the service requires an estimate and secstant_scan_start has no estimate_id, it creates the estimate and returns status estimate_pending with wait_id estimate:<id> and scan_arguments. Pass that wait_id to secstant_wait until the estimate is completed. Then " + COST_DECISION + " Call secstant_scan_start again with scan_arguments, which carry the estimate_id and the exact commit, base, scope and team of the estimate, only after the user decided to start.",
  "secstant_estimate_create prices a scan without starting it. Use it only when the user wants the cost first.",
  "The tools do not ask the user anything and apply no limit of their own: the service refuses a scan that the account's credits, spend limits or cost limit do not allow.",
  "A paid submission requires an idempotency_key. If secstant_scan_start returns ready_to_start, use its scan_arguments for the authorized scan. After submission_unknown, retry with the returned scan_arguments. After cancellation or a lost response, add recover: true to the original pinned scan_arguments before resubmitting. If the arguments were lost, check scan history before starting again. Use a fresh key for a new scan.",
  "An estimate created on this computer is pending until a scan uses it or secstant_estimate_cancel clears it. While one is pending, secstant_estimate_create and secstant_scan_start for another scan return code pending_estimate. Ask the user whether to start its scan or cancel it.",
  "Long operations return a wait_id (scan:<id> or estimate:<id>). Pass it to secstant_wait until status is no longer running, waiting at least retry_after_seconds between calls when returned. An estimate typically takes 60 seconds, or 1200 with deep_estimate or a base, and a scan at least 1800.",
  "A private repository needs a GitHub token with read access to its contents in SECSTANT_GITHUB_TOKEN of this server's environment. The tools take no token. When it is missing, ask the user to set it in the MCP server's configuration. Never ask the user to paste a token into the conversation.",
  "Findings have no ids: they are numbered by severity within one scan, and secstant_scan_get takes that number.",
  `A completed scan returns the counts by severity and its ${FINDINGS_PAGE} most severe findings. secstant_scan_get pages through the rest and opens one finding. Give the user the counts and the findings returned, then ask which finding or severity to open. Do not list every finding. \`secstant scan findings <scan-id> --out <file>\` in a terminal writes all findings to a file.`,
  "The tools need a sign-in. Code sign_in_required means the sign-in page was opened in the user's browser and the message carries its address and code. Show both to the user and call the tool again once they have signed in.",
  "Code account_required means the user has several Secstant accounts and the message names them: ask the user which one and call secstant_account with `account` set to its name, then repeat the tool that failed. Do not choose for the user. secstant_account with `account` also moves a signed-in user to another of their accounts.",
  "Code client_outdated means this secstant is older than the minimum version. For Claude Desktop, install the latest secstant.mcpb and restart Desktop. For a CLI-backed MCP server, run `secstant update` and restart the server.",
  "Errors are JSON {status, code, message}. The message says what to do.",
].join(" ");

export const DEFAULT_WAIT_SECONDS = 30;
export const MAX_WAIT_SECONDS = 3600;

const jobInput = {
  repository: z.string().min(1).describe("GitHub repository: owner/name, github.com/owner/name or https://github.com/owner/name"),
  ref: z.string().optional().describe("Branch, tag or full commit SHA (default: the default branch)"),
  scope: z.array(z.string()).optional().describe("Repository paths to scan (default: the whole repository)"),
  base: z.string().optional().describe("Scan only the changes since this branch, tag or 40-character commit SHA. Such a scan needs an estimate"),
  base_last_scan: z.boolean().optional().describe("Scan only the changes since the account's last completed scan of this repository. Not together with base"),
  team: z.string().optional().describe("Team id or name, needed when the user is in more than one team (secstant_account lists them)"),
  deep_estimate: z
    .boolean()
    .optional()
    .describe("Price the scan by building the repository on the service (about 1200 seconds) instead of from file sizes (about 60 seconds). A scan with base or base_last_scan always uses it"),
};

class ServiceToolContext extends ServiceContext {
  readonly warnings: string[] = [];

  constructor(session: ServiceSession) {
    super(session.input, { auths: session.auths, channel: "mcp" });
  }

  override warn(text: string): void {
    this.warnings.push(text);
    super.warn(text);
  }
}

export class ServiceSession extends McpSessionBase<ServiceToolContext> {
  readonly input: CommandInput;
  readonly auths = new AuthRegistry(
    {
      waitMs: SIGN_IN_WAIT_MS,
      openBrowser: true,
      accountHint: "call secstant_account with the account name",
      announce: (prompt) => process.stderr.write(`secstant mcp: ${signInLines(prompt).join(" ")}\n`),
    },
    signInConfigFrom(undefined),
  );

  constructor(input: CommandInput) {
    super();
    this.input = input;
  }

  context(): ServiceToolContext {
    return new ServiceToolContext(this);
  }
}

function jobWaitId(handle: JobHandle): string {
  return `${handle.kind}:${handle.id}`;
}

function parseJobWaitId(waitId: string): JobHandle {
  const match = /^(scan|estimate):(.+)$/.exec(waitId);
  if (!match) throw new ToolError("invalid_argument", `${waitId} is not a wait_id, expected scan:<id> or estimate:<id>`);
  return { kind: match[1] as JobHandle["kind"], id: match[2] };
}

function estimateResult(estimate: Estimate): Record<string, unknown> {
  const processing = estimate.status === "processing";
  return {
    estimate_id: estimate.id,
    status: estimate.status,
    estimated_cost_usd: estimate.estimated_cost_usd ?? null,
    estimated_credits: estimate.estimated_credits ?? null,
    estimated_scan_seconds: estimate.estimated_scan_seconds ?? null,
    estimated_completion_seconds: processing ? (estimate.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS) : null,
    error: withFailureAction(estimate).error ?? null,
    ...(estimate.status === "completed" ? { next: `Before a scan is started against this estimate, ${COST_DECISION} If the user decides to start, call secstant_scan_start with the scan_arguments that came with this estimate.` } : {}),
  };
}

interface FindingsPage {
  severities?: readonly string[];
  limit?: number;
  offset?: number;
}

function scanResult(scan: Scan, page: FindingsPage = {}): Record<string, unknown> {
  const done = scan.status === "completed" && Array.isArray(scan.findings);
  const running = !done && scan.status !== "failed";
  const all = done ? numberedFindings(scan) : [];
  const selected = done ? selectFindings(scan, page.severities ?? []) : [];
  const offset = page.offset ?? 0;
  const shown = selected.slice(offset, offset + (page.limit ?? FINDINGS_PAGE));
  const more = Math.max(0, selected.length - offset - shown.length);
  return {
    scan_id: scan.id,
    status: scan.status === "completed" && !done ? "processing" : scan.status,
    repositories: scan.repositories ?? [],
    estimated_completion_seconds: running ? (scan.estimated_completion_seconds ?? SCAN_MINIMUM_SECONDS) : null,
    error: withFailureAction(scan).error ?? null,
    ...(done
      ? {
          cost_usd: scan.cost_usd ?? null,
          credits: scan.credits ?? null,
          summary: scan.summary ?? null,
          notes: scan.notes ?? null,
          finding_count: all.length,
          severity_counts: severityCounts(all),
          findings: shown.map(({ number, finding }) => ({
            number,
            severity: finding.severity,
            confidence: finding.confidence ?? null,
            title: finding.title,
            files: findingFiles(finding),
          })),
          more_findings: more,
          next_offset: more > 0 ? offset + shown.length : null,
          ...(more > 0 ? { next: `${more} more findings: call secstant_scan_get with offset ${offset + shown.length}, or narrow them with severity.` } : {}),
        }
      : {}),
  };
}

function findingResult(scan: Scan, number: number, full: boolean): Record<string, unknown> {
  const { finding } = findingByNumber(completedScan(scan, `secstant_wait with wait_id scan:${scan.id}`), number);
  const identity = { scan_id: scan.id, number };
  if (full) return { ...identity, ...finding };
  return {
    ...identity,
    severity: finding.severity,
    confidence: finding.confidence ?? null,
    title: finding.title,
    description: finding.description,
    recommendation: finding.recommendation ?? null,
    details: (finding.details ?? []).map((detail) => ({ file_path: detail.file_path, explanation: detail.explanation ?? null })),
    next: 'The code snippets and fixes are left out; call again with detail "full" to get them.',
  };
}

async function waitForJob(
  service: ServiceClient,
  handle: JobHandle,
  timeoutSeconds: number | undefined,
  signal: AbortSignal,
): Promise<Record<string, unknown>> {
  let waitId: string | undefined;
  const timeout = AbortSignal.timeout(Math.min(timeoutSeconds ?? DEFAULT_WAIT_SECONDS, MAX_WAIT_SECONDS) * 1000);
  const combined = AbortSignal.any([signal, timeout]);
  let remaining: number | null = null;
  let retryAt = 0;
  const onRateLimit = (until: number) => { retryAt = until; };
  try {
    const resolve = handle.kind === "scan" ? resolveScanId : resolveEstimateId;
    const id = await resolve(service, handle.id, combined);
    waitId = jobWaitId({ kind: handle.kind, id });
    const result =
      handle.kind === "scan"
        ? scanResult(
            await waitForScan(service, id, {
              signal: combined,
              onRateLimit,
              onPoll: (scan) => {
                remaining = scan.estimated_completion_seconds ?? SCAN_MINIMUM_SECONDS;
              },
            }),
          )
        : estimateResult(
            await waitForEstimate(service, id, {
              signal: combined,
              onRateLimit,
              onPoll: (estimate) => {
                remaining = estimate.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS;
              },
            }),
          );
    return { wait_id: waitId, ...result };
  } catch (error) {
    signal.throwIfAborted();
    const rateLimited = error instanceof SecstantApiError && error.status === 429;
    if (rateLimited) {
      if (!waitId) {
        const seconds = error.retryAfterSeconds;
        throw new ToolError(error.code ?? "rate_limited", errorBody(error).message, error.status, {
          reference: handle.id,
          ...(seconds === null ? {} : { retry_after_seconds: seconds }),
        });
      }
      retryAt = error.retryAt ?? 0;
    } else if (error instanceof SecstantApiError && !retryableWaitError(error)) {
      throw error;
    }
    const retryAfter = Math.ceil((retryAt - Date.now()) / 1000);
    const deferred = rateLimited && retryAfter > 0;
    if (error instanceof SignInError || !(timeout.aborted || deferred)) throw error;
    if (!waitId) throw new ToolError("lookup_timeout", "Job ID lookup timed out. Retry with the full ID or a longer timeout.");
    return {
      status: "running",
      wait_id: waitId,
      estimated_completion_seconds: remaining,
      ...(retryAfter > 0 ? { retry_after_seconds: retryAfter, next: `Wait at least ${retryAfter} seconds before calling secstant_wait again.` } : {}),
    };
  }
}

function jobInputOf(args: JobArguments): JobInput {
  return {
    repository: args.repository,
    ref: args.ref,
    scope: args.scope,
    base: args.base,
    baseLastScan: args.base_last_scan === true,
    team: args.team,
    token: process.env.SECSTANT_GITHUB_TOKEN,
  };
}

function resolvedFields(job: ResolvedJob): Record<string, unknown> {
  return {
    account: job.account.company.name,
    repository: job.repository.url,
    commit_sha: job.commitSha,
    base_commit_sha: job.baseSha,
    scope: job.scope,
    team_id: job.teamId,
  };
}

async function preflight(service: ServiceClient, accountId: string, options: { estimateId?: string; idempotencyKey?: string } = {}): Promise<void> {
  if (options.idempotencyKey && knownIdempotencyKey(service.baseUrl, options.idempotencyKey)) return;
  const pending = await findPendingEstimate(service, options.estimateId);
  if (!pending) return;
  const { remembered } = pending;
  throw new ToolError(
    "pending_estimate",
    `estimate ${pending.reference} is pending, start its scan: call secstant_scan_start with the scan_arguments of this error, or cancel it: call secstant_estimate_cancel with the estimate_id of this error`,
    null,
    {
      estimate_id: remembered.id,
      estimate_status: pending.status,
      wait_id: jobWaitId({ kind: "estimate", id: remembered.id }),
      scan_arguments: {
        account_id: remembered.scanAttempt?.accountId ?? remembered.accountId ?? accountId,
        pin_team: true,
        ...(remembered.scanAttempt && { idempotency_key: remembered.scanAttempt.key }),
        repository: remembered.repository.replace(/^https:\/\/github\.com\//, ""),
        ref: remembered.commitSha,
        ...(remembered.baseSha ? { base: remembered.baseSha } : {}),
        ...(remembered.scope.length > 0 ? { scope: remembered.scope } : {}),
        ...(remembered.teamId ? { team: remembered.teamId } : {}),
        estimate_id: remembered.id,
      },
    },
  );
}

function scanArguments(job: ResolvedJob, estimateId: string | undefined, idempotencyKey = newIdempotencyKey()): Record<string, unknown> {
  return {
    account_id: job.account.company.id,
    repository: repositoryLabel(job.repository),
    ref: job.commitSha,
    ...(job.baseSha ? { base: job.baseSha } : {}),
    ...(job.scope.length > 0 ? { scope: job.scope } : {}),
    ...(job.teamId ? { team: job.teamId } : {}),
    pin_team: true,
    ...(estimateId ? { estimate_id: estimateId } : {}),
    idempotency_key: idempotencyKey,
  };
}

export function registerServiceTools(server: McpServer, session: ServiceSession): void {
  server.registerTool(
    "secstant_account",
    {
      description:
        "Show the signed-in Secstant user: account, role, permissions, credits, the scan cost limit, whether the plan requires an estimate before a scan, and the teams with their ids. The first call opens the sign-in page in the user's browser when no sign-in is stored. With `account`, signs in to that one of the user's accounts, or moves the sign-in to it. Use it after account_required, with the account the user chose.",
      inputSchema: {
        account: z.string().optional().describe("Name of the Secstant account to use, when the user has several"),
      },
    },
    (args) =>
      session.run(async (context) => {
        const wanted = args.account?.trim();
        if (wanted) await context.serviceAuth().useAccount(wanted);
        const service = await context.service();
        const [account, teams] = await Promise.all([service.account(), service.teams()]);
        return accountSummary(service.baseUrl, account, teams, context.serviceAuth(service.baseUrl).stored()?.user ?? null);
      }),
  );

  server.registerTool(
    "secstant_estimate_create",
    {
      description:
        "Price a scan of a GitHub repository through the Secstant service without starting the scan. The price comes from the sizes of the repository's source files and takes about 60 seconds. With deep_estimate true, or with base or base_last_scan, the service builds the repository, which is more exact and takes about 20 minutes or more. Returns estimate_id, wait_id (estimate:<id>) and scan_arguments. Pass wait_id to secstant_wait until status is completed (the result then has the cost, in credits for a credit-billed account and in USD otherwise) and show the cost to the user. Pass scan_arguments to secstant_scan_start only after the user decided to start the scan: the scan must use the estimate's exact commit, base, scope and team. If the user decides not to scan, call secstant_estimate_cancel. The estimate is pending until then and no other estimate or scan starts. secstant_scan_start creates a required estimate by itself, so call this tool only to learn the cost before deciding to scan.",
      inputSchema: jobInput,
      annotations: { openWorldHint: true },
    },
    (args, { signal }) =>
      session.run(async (context) => {
        await requireMinimumVersion(cliVersion());
        const { job, service } = await prepareJob(await context.service(), jobInputOf(args), signal);
        await preflight(service, job.account.company.id);
        const accepted = await submitEstimate(service, job, { deep: args.deep_estimate === true, deepOption: "deep_estimate", signal });
        rememberEstimate(service.baseUrl, accepted.id, job);
        return {
          estimate_id: accepted.id,
          wait_id: jobWaitId({ kind: "estimate", id: accepted.id }),
          status: "running",
          ...resolvedFields(job),
          estimated_completion_seconds: accepted.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS,
          scan_arguments: scanArguments(job, accepted.id),
          next: "Call secstant_wait with wait_id until status is completed, then follow the `next` of its result.",
        };
      }),
  );

  server.registerTool(
    "secstant_estimate_get",
    {
      description:
        "Show an estimate: status (processing, completed or failed), estimated cost in credits for a credit-billed account and in USD otherwise, estimated scan time, and when it failed its error with the action to take.",
      inputSchema: { estimate_id: z.string().min(1).describe("Full estimate ID or unique prefix from recent history") },
      annotations: { readOnlyHint: true },
    },
    (args, extra) =>
      session.run(async (context) => {
        const service = await context.service();
        const id = await resolveEstimateId(service, args.estimate_id, extra.signal);
        return estimateResult(await service.getEstimate(id, { signal: extra.signal }));
      }),
  );

  server.registerTool(
    "secstant_estimate_cancel",
    {
      description:
        "Clear the pending estimate on this computer so that another estimate or scan can start. Without estimate_id, clears the pending one. The service keeps the estimate. Call it only after the user decided not to start the scan of that estimate.",
      inputSchema: { estimate_id: z.string().optional().describe("Estimate id, or the start of it (default: the pending estimate)") },
    },
    (args) =>
      session.run(async (context) => {
        const result = cancelPendingEstimate((await context.service()).baseUrl, args.estimate_id);
        return { estimate_id: result.id, cancelled: result.cancelled };
      }),
  );

  server.registerTool(
    "secstant_scan_start",
    {
      description:
        "Scan a GitHub repository for security vulnerabilities through the Secstant service. The scan is charged to the user's account. The tool does not ask the user anything, and the service refuses a scan the account's credits, spend limits or cost limit do not allow. " +
        "When the service requires an estimate and estimate_id is absent, returns estimate_pending. Wait for the quote, show its cost to the user, and use its scan_arguments only after the user decides to start. " +
        "When ready to submit, a call without an idempotency_key returns ready_to_start with pinned scan_arguments and a new key. Pass those arguments back to submit. A caller that already has a key can supply it directly. " +
        "An accepted scan returns scan_id and wait_id. After submission_unknown, reuse the returned scan_arguments. If the response was lost or cancelled, use the original pinned scan_arguments with recover: true.",
      inputSchema: {
        ...jobInput,
        pin_team: z.boolean().optional().describe("Require the exact team ID in team, or no team if omitted. Keep this field from scan_arguments."),
        recover: z.boolean().optional().describe("Replay the original scan request after an uncertain submission. Keep its account ID and idempotency key."),
        account_id: z.string().min(1).optional().describe("Account ID from scan_arguments. Keep it on retries so a change of account is detected."),
        estimate_id: z.string().optional().describe("Full ID or unique prefix of a completed estimate for the same repository, commit, base, scope and team"),
        idempotency_key: z.string().optional().describe("UUID for this scan. Keep it across retries. Omit it to receive one before submission"),
      },
      annotations: { openWorldHint: true },
    },
    (args, { signal }) =>
      session.run(async (context) => {
        await requireMinimumVersion(cliVersion());
        const given = validateIdempotencyKey(args.idempotency_key, args.recover, args.account_id);
        // Earlier versions pinned the account, key and commit but omitted pin_team.
        const legacyPrepared = args.account_id !== undefined && given !== undefined && isObjectId(args.ref ?? "");
        const { job, service } = await prepareJob(await context.service(), {
          ...jobInputOf(args),
          expectedAccountId: args.account_id,
          recover: args.recover,
          pinTeam: args.pin_team ?? legacyPrepared,
        }, signal);
        signal.throwIfAborted();
        const reference = args.estimate_id?.trim();
        const estimateId = reference ? await resolveEstimateId(service, reference, signal) : undefined;
        await preflight(service, job.account.company.id, { estimateId, idempotencyKey: given });

        if (!estimateId && !args.recover) {
          const requirement = estimateRequirement(job.account, job.baseSha !== null);
          if (requirement.required) {
            const created = await submitEstimate(service, job, { deep: args.deep_estimate === true, deepOption: "deep_estimate", signal });
            rememberEstimate(service.baseUrl, created.id, job);
            return {
              status: "estimate_pending",
              reason: `An estimate is required before this scan: ${estimateReasonText(requirement)}.`,
              estimate_id: created.id,
              wait_id: jobWaitId({ kind: "estimate", id: created.id }),
              ...resolvedFields(job),
              estimated_completion_seconds: created.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS,
              scan_arguments: scanArguments(job, created.id, given),
              next: "Call secstant_wait with wait_id until the estimate status is completed, then follow the `next` of its result.",
            };
          }
        }

        if (!given) {
          const estimate = estimateId ? recallEstimate(service.baseUrl, estimateId) : null;
          const attempt = estimate?.state === "pending" ? estimate.scanAttempt : undefined;
          if (attempt && attempt.accountId !== job.account.company.id) {
            throw new ToolError("account_mismatch", "This scan was submitted under a different account. Switch back before retrying.");
          }
          const prepared = scanArguments(job, estimateId, attempt?.key);
          return {
            status: "ready_to_start",
            ...resolvedFields(job),
            scan_arguments: prepared,
            recovery_arguments: { ...prepared, recover: true },
            next: "Submit the authorized scan with scan_arguments. If that call is cancelled or its response is lost, call secstant_scan_start with recovery_arguments.",
          };
        }
        const retry = "use the same account" + (job.token ? " and the same GitHub token in SECSTANT_GITHUB_TOKEN" : "")
          + ", then call secstant_scan_start with the returned scan_arguments to recover the same scan";
        const accepted = await submitScan(service, job, estimateId, given, retry, signal, { ...scanArguments(job, estimateId, given), recover: true });
        if (estimateId) markEstimateUsed(service.baseUrl, estimateId, accepted.id);
        const estimate = estimateId ? await service.getEstimate(estimateId).catch(() => null) : null;
        return {
          scan_id: accepted.id,
          wait_id: jobWaitId({ kind: "scan", id: accepted.id }),
          status: "running",
          replayed: accepted.replayed === true,
          idempotency_key: given,
          estimate_id: estimateId ?? null,
          ...resolvedFields(job),
          team_id: accepted.team_id === undefined ? job.teamId : accepted.team_id,
          estimated_completion_seconds: scanSeconds(accepted, estimate),
          next: "Call secstant_wait with wait_id until status is completed or failed, then secstant_scan_get for the findings.",
        };
      }),
  );

  server.registerTool(
    "secstant_scan_list",
    {
      description: "List the scans of the user's account, newest first: id, status, repository, commit, cost, team and who started it. The service returns no total count.",
      inputSchema: {
        status: z.enum(["pending", "processing", "completed", "failed"]).optional().describe("Only scans with this status"),
        limit: z.number().int().min(1).max(100).optional().describe("Number of scans (default 20)"),
        offset: z.number().int().min(0).optional().describe("Skip this many scans"),
      },
      annotations: { readOnlyHint: true },
    },
    (args) =>
      session.run(async (context) => {
        const service = await context.service();
        const paging = { status: args.status, limit: args.limit ?? 20, offset: args.offset ?? 0 };
        const list = await service.listScans(paging);
        return {
          count: list.scans.length,
          offset: list.offset,
          scans: list.scans.map((scan) => ({
            scan_id: scan.id,
            status: scan.status,
            completed: scan.completed,
            created: scan.created_date,
            repositories: scan.repositories ?? [],
            description: scan.description,
            cost_usd: scan.cost_usd,
            credits: scan.credits ?? null,
            team_id: scan.team_id,
            initiated_by: scan.initiated_by ?? null,
          })),
        };
      }),
  );

  server.registerTool(
    "secstant_scan_get",
    {
      description:
        `Show a scan. A completed scan returns its finding counts by severity and its findings ${FINDINGS_PAGE} at a time, most severe first (number, severity, confidence, title, files). offset and limit page through them, severity narrows them, and more_findings says how many are left. Pass \`finding\` to get one finding: description, recommendation and the explanation of each place it is in. With detail "full" it also returns the code snippets and fixes. Findings are numbered by severity, then confidence, within the scan. The service gives them no ids and no line numbers. A failed scan carries its error with the action to take.`,
      inputSchema: {
        scan_id: z.string().min(1).describe("Full scan ID or unique prefix from recent history"),
        severity: z.array(z.string()).optional().describe("Only findings of these severities"),
        limit: z.number().int().min(1).max(MAX_FINDINGS_PAGE).optional().describe(`Number of findings (default ${FINDINGS_PAGE})`),
        offset: z.number().int().min(0).optional().describe("Skip this many findings"),
        finding: z.number().int().min(1).optional().describe("Finding number from the list"),
        detail: z.enum(["concise", "full"]).optional().describe("With `finding`: concise (default) leaves out code snippets and fixes"),
      },
      annotations: { readOnlyHint: true },
    },
    (args, extra) =>
      session.run(async (context) => {
        const service = await context.service();
        const id = await resolveScanId(service, args.scan_id, extra.signal);
        const scan = await service.getScan(id, { signal: extra.signal });
        if (args.finding === undefined) return scanResult(scan, { severities: args.severity, limit: args.limit, offset: args.offset });
        return findingResult(scan, args.finding, args.detail === "full");
      }),
  );

  server.registerTool(
    "secstant_wait",
    {
      description: `Block until the scan or estimate behind a wait_id (scan:<id> or estimate:<id>) ends or timeout_seconds (default ${DEFAULT_WAIT_SECONDS}) passes. On timeout after ID resolution it returns status running and the full wait_id to pass again. When retry_after_seconds is present, wait at least that long before resuming. If a prefix lookup times out, retry with the full ID or a longer timeout. The service is polled every 15 seconds. An estimate typically takes 1200 seconds, a scan at least 1800.`,
      inputSchema: {
        wait_id: z.string().min(1).describe("scan:<id> or estimate:<id>, with a full ID or a unique prefix from recent history"),
        timeout_seconds: z.number().int().min(1).max(MAX_WAIT_SECONDS).optional().describe(`Wait limit in seconds (default ${DEFAULT_WAIT_SECONDS})`),
      },
      annotations: { readOnlyHint: true },
    },
    (args, extra) =>
      session.run(async (context) => waitForJob(await context.service(), parseJobWaitId(args.wait_id), args.timeout_seconds, extra.signal)),
  );
}
