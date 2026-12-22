import { existsSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { extname, isAbsolute, join, resolve } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult, RequestId } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { SecstantApiError } from "../kernel/http";
import { errorBody, ToolError } from "../kernel/errors";
import { cliVersion, type CommandInput } from "../kernel/framework";
import { McpSessionBase, SIGN_IN_WAIT_MS, USER_ANSWER_MS, askUser, canAskUser } from "../kernel/mcp";
import { printable } from "../kernel/output";
import { checkedToken, setSurface } from "./github-token";
import { accountSummary, costText, newIdempotencyKey, withFailureAction, type Estimate, type Scan, type ServiceClient } from "./api";
import { AuthRegistry, serviceLabel } from "./auth";
import { ServiceContext, scanUrl, signInConfigFrom, signInLines } from "./context";
import { SignInError, accessFlagsOf, readSignIn, withOwnKeychainNotice, writeAccessFlags } from "./credentials";
import { registerPocIssueTools } from "./poc-issues-mcp";
import { POC_POLL_MS, POC_WAIT_TEXT, PocGate, cachedPocAccess, parsePocWaitId, registerPocTools, waitForPocJobs } from "./poc-mcp";
import { completedScan, findingByNumber, findingFiles, findingsFileText, numberedFindings, repositoriesText, selectFindings, severityCounts, type NumberedFinding } from "./findings";
import { isObjectId, repositoryLabel } from "./github";
import {
  ESTIMATE_TYPICAL_SECONDS,
  SCAN_MINIMUM_SECONDS,
  cancelPendingEstimate,
  estimateForScan,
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
  scanHeld,
  scanSeconds,
  sendRequoteAnswer,
  shortId,
  storedGuidance,
  submitEstimate,
  submitScan,
  validateIdempotencyKey,
  waitForEstimate,
  waitForScan,
  validateGuidance,
  type JobInput,
  type ResolvedJob,
} from "./jobs";
import { ACCEPT_DELAY, CANNOT_ANSWER, acceptRefusal, amountText, heldRequote, presentHeld, presentRequote, requoteSummary, sameAmount, type RequoteView } from "./requote";
import { requireMinimumVersion } from "./update";

type JobHandle = { kind: "scan" | "estimate"; id: string };

interface JobArguments {
  repository: string;
  ref?: string;
  scope?: string[];
  base?: string;
  base_last_scan?: boolean;
  team?: string;
  guidance?: string;
}

const FINDINGS_PAGE = 5;
const MAX_FINDINGS_PAGE = 100;
const FINDINGS_DETAIL_CHARS = 60_000;

const COST_DECISION =
  "tell the user that starting the scan is charged to their account and how much the estimate says it costs, and let the user decide whether to start or cancel.";

const UNPRICED_DECISION =
  "tell the user the repository and commit, that the scan is charged to their account and that its cost is not known without an estimate, and let the user decide whether to start, to get the cost first with secstant_estimate_create, or not to scan.";

const DIALOG_DECISION =
  "That call shows the user a confirmation dialog with the repository, the commit and the cost, and submits only when they accept, so do not ask for the same confirmation in the conversation.";

const REQUOTE_DECISION =
  "Tell the user the original and the revised estimate from `requote` (in its `unit`), that accepting resumes the scan and charges it up to the revised estimate, and that declining stops it without a charge. Let the user decide. Then call secstant_scan_requote with their answer. Do not call secstant_wait for this scan before an answer was sent: nothing changes until then.";

const REQUOTE_DIALOG =
  "Write one sentence to the user with the original and the revised estimate from `requote` (in its `unit`), then in the same turn call secstant_scan_requote with answer accept and requote.revised as revised_amount. That call is how the user is asked: it shows them a confirmation dialog with both prices, and sends the accept only when they confirm. Do not ask them first, in the conversation or with a question tool, because they would have to confirm twice. If the user already said to stop the scan, call it with answer decline instead. Do not call secstant_wait for this scan before an answer was sent: nothing changes until then.";

export const SERVICE_MCP_INSTRUCTIONS = [
  "Secstant scans GitHub repositories for security vulnerabilities through the Secstant service, under the user's Sigma Prime account. A scan is charged to the account.",
  "The service scans a commit on GitHub, not local files. When the user asks to scan a local checkout, use its GitHub remote, tell the user which branch or commit will be scanned, and warn them if the checkout has changes that are not committed and pushed.",
  "Flow: secstant_account (credits, cost limit, teams) -> secstant_scan_start -> secstant_wait -> secstant_scan_get.",
  "If the user has documentation, invariants or a threat model for the repository, pass it as guidance.",
  "A scan whose expected cost exceeds its estimate is paused by the service with status awaiting_approval and a `requote` holding the original and the revised estimate. secstant_wait and secstant_scan_get return it. Accepting resumes the scan and charges it up to the revised estimate. Declining stops it without a charge. Follow the `next` of that result to get the user's decision. When `requote.can_answer` is false, the user may not answer it. After an answer, secstant_wait reports what became of it: the scan runs on, has failed with estimate_not_accepted, or is awaiting_approval again because the answer was not applied.",
  "When the service requires an estimate and secstant_scan_start has no estimate_id, it creates the estimate and returns status estimate_pending with wait_id estimate:<id> and scan_arguments. Pass that wait_id to secstant_wait until the estimate is completed, then follow the `next` of its result. scan_arguments carry the estimate_id and the exact commit, base, scope and team of the estimate.",
  "Starting a scan is the user's decision. When the client can show dialogs, secstant_scan_start asks the user to confirm before it submits, and returns status not_started when they did not. secstant_scan_requote asks the same way before it sends an accept, and returns answer not_sent when they did not confirm. Otherwise no tool asks the user, so get their decision in the conversation first. The `next` of a result says which of the two applies.",
  "secstant_estimate_create prices a scan without starting it. Use it only when the user wants the cost first.",
  "The service refuses a scan that the account's credits, spend limits or cost limit do not allow. The one check the tools make themselves: secstant_scan_requote does not send an accept that the account's credits or cost limit cannot cover, because the service would end the scan.",
  "A paid submission requires an idempotency_key. If secstant_scan_start returns ready_to_start, that call submitted and charged nothing: follow its `next`. After submission_unknown, retry with the returned scan_arguments. After cancellation or a lost response, add recover: true to the original pinned scan_arguments before resubmitting. If the arguments were lost, check scan history before starting again. Use a fresh key for a new scan.",
  "An estimate created on this computer is pending until a scan uses it or secstant_estimate_cancel clears it. While one is pending, secstant_estimate_create and secstant_scan_start for another scan return code pending_estimate. Ask the user whether to start its scan or cancel it.",
  "Long operations return a wait_id (scan:<id> or estimate:<id>). Pass it to secstant_wait until status is no longer running, waiting at least retry_after_seconds between calls when returned. A scan can also end the wait with status awaiting_approval. An estimate typically takes 60 seconds, or 1200 with deep_estimate or a base, and a scan at least 1800.",
  "A private repository needs a GitHub token with read access to its contents in SECSTANT_GITHUB_TOKEN of this server's environment. The tools take no token. When Secstant cannot read a repository, the error can name several repositories and carry several links, each a pre-filled GitHub link that creates a token with contents read, and a classic token link when the repositories span several owners or the user is an outside collaborator. The classic token's repo scope reads and writes every repository the account can reach, so name that when you offer it. Give the user the links, tell them to select all of the named repositories on the token page and generate the token, then to set it as SECSTANT_GITHUB_TOKEN in the MCP server's environment and restart the server. The gh login is never used for this token. Never ask the user to paste a token into the conversation.",
  "scan_url is the web page of a scan, where the user can follow it and read its findings. Give it to the user as it is. When a result has no scan_url, do not guess an address: the user can ask for the scan by its scan_id. account_page_url manages the account and shows no scans.",
  "Findings have no ids: they are numbered by severity within one scan, and secstant_scan_get takes that number.",
  `A completed scan returns the counts by severity and its ${FINDINGS_PAGE} most severe findings. secstant_scan_get pages through the rest and opens one finding. Give the user the counts and the findings returned, then ask which finding or severity to open. Do not list every finding. To work on several findings, pass their numbers together in \`findings\` of secstant_scan_get instead of one call each. secstant_findings_save writes the findings in full to a file on this computer.`,
  "The tools need a sign-in. Code sign_in_required means the sign-in page was opened in the user's browser and the message carries its address and code. Show both to the user and call the tool again once they have signed in.",
  "Code account_required means the user has several Secstant accounts and the message names them: ask the user which one and call secstant_account with `account` set to its name, then repeat the tool that failed. Do not choose for the user. secstant_account with `account` also moves a signed-in user to another of their accounts.",
  "Code client_outdated means this secstant is older than the minimum version. For Claude Desktop, install the latest secstant.mcpb and restart Desktop. For a CLI-backed MCP server, run `secstant update` and restart the server.",
  "Errors are JSON {status, code, message}. The message says what to do.",
].join(" ");

const GUIDANCE_DESCRIPTION =
  "Context the code does not show: documentation, invariants that must hold, and the threat model (which callers and inputs are trusted, which features are off by default, what is out of scope). The review treats it as true: an interface it marks trusted lowers the severity of findings reachable only through it, and severity rules it gives are applied. Pass only text the user wrote or approved, and no secrets. At most 16384 bytes.";

export const DEFAULT_WAIT_SECONDS = 30;
export const MAX_WAIT_SECONDS = 3600;

const jobInput = {
  repository: z.string().min(1).describe("GitHub repository: owner/name, github.com/owner/name or https://github.com/owner/name. Only commits pushed to GitHub are scanned"),
  ref: z.string().optional().describe("Branch, tag or full commit SHA (default: the default branch)"),
  scope: z.array(z.string()).optional().describe("Repository paths to scan (default: the whole repository)"),
  base: z.string().optional().describe("Scan only the changes since this branch, tag or 40-character commit SHA. Such a scan needs an estimate"),
  base_last_scan: z.boolean().optional().describe("Scan only the changes since the account's last completed scan of this repository. Not together with base"),
  team: z.string().optional().describe("Team id or name, needed when the user is in more than one team (secstant_account lists them)"),
  deep_estimate: z
    .boolean()
    .optional()
    .describe("Price the scan by building the repository on the service (about 1200 seconds) instead of from file sizes (about 60 seconds). A scan with base or base_last_scan always uses it"),
  guidance: z.string().optional().describe(GUIDANCE_DESCRIPTION),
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
  readonly unconfirmedKeys = new Map<string, "declined" | "closed" | "timeout">();
  readonly pocGate: PocGate;
  dialogsWork = true;
  answerMs = USER_ANSWER_MS;
  pocPollMs = POC_POLL_MS;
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
    setSurface("mcp");
    this.input = input;
    this.pocGate = new PocGate(cachedPocAccess(input));
  }

  context(): ServiceToolContext {
    return new ServiceToolContext(this);
  }

  // A tool call can complete a sign-in or switch the signed-in user, which rewrites the cached PoC access.
  override async run(work: (context: ServiceToolContext) => Promise<unknown>): Promise<CallToolResult> {
    try {
      return await withOwnKeychainNotice(() => super.run(work));
    } finally {
      this.pocGate.sync(cachedPocAccess(this.input));
    }
  }

  async refreshPocAccess(): Promise<void> {
    const context = this.context();
    const { baseUrl } = context.resolveService();
    const signedIn = readSignIn(baseUrl);
    if (!signedIn) return;
    const me = await context.storedSignInOnly().client.me();
    await writeAccessFlags(baseUrl, signedIn, accessFlagsOf(me) ?? { staff: false });
    this.pocGate.sync(cachedPocAccess(this.input));
  }
}

function jobWaitId(handle: JobHandle): string {
  return `${handle.kind}:${handle.id}`;
}

function parseJobWaitId(waitId: string, poc: boolean): JobHandle {
  const match = /^(scan|estimate):(.+)$/.exec(waitId);
  if (!match) throw new ToolError("invalid_argument", `${waitId} is not a wait_id, expected scan:<id>${poc ? ", estimate:<id> or poc:<id>" : " or estimate:<id>"}`);
  return { kind: match[1] as JobHandle["kind"], id: match[2] };
}

function estimateResult(estimate: Estimate, dialog: boolean, repository?: string): Record<string, unknown> {
  const processing = estimate.status === "processing";
  return {
    estimate_id: estimate.id,
    status: estimate.status,
    estimated_cost_usd: estimate.estimated_cost_usd ?? null,
    estimated_credits: estimate.estimated_credits ?? null,
    estimated_scan_seconds: estimate.estimated_scan_seconds ?? null,
    estimated_completion_seconds: processing ? (estimate.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS) : null,
    error: withFailureAction(estimate, repository ? [repository] : undefined).error ?? null,
    ...(estimate.status === "completed"
      ? {
          next: dialog
            ? `Tell the user how much the estimate says the scan costs. If the user wants the scan, call secstant_scan_start with the scan_arguments that came with this estimate. ${DIALOG_DECISION} If the user does not want it, call secstant_estimate_cancel.`
            : `Before a scan is started against this estimate, ${COST_DECISION} If the user decides to start, call secstant_scan_start with the scan_arguments that came with this estimate.`,
        }
      : {}),
  };
}

interface FindingsPage {
  severities?: readonly string[];
  limit?: number;
  offset?: number;
}

function scanLink(baseUrl: string, scanId: string): { scan_url?: string } {
  const url = scanUrl(baseUrl, scanId);
  return url ? { scan_url: url } : {};
}

function heldNext(scan: Scan, view: RequoteView, dialog: boolean): string {
  if (view.answer_pending) {
    return `An answer to the revised estimate is queued and the service has not applied it yet. ${ACCEPT_DELAY} Call secstant_wait with wait_id scan:${scan.id}, and again while it returns running.`;
  }
  if (view.can_answer === false) {
    return `The scan is paused because its expected cost exceeds the original estimate. The user's role does not allow them to accept or decline it, so do not ask them to decide. Tell them both prices from \`requote\` and that: ${CANNOT_ANSWER} Do not call secstant_wait for this scan before someone has answered: nothing changes until then.`;
  }
  const refusal = acceptRefusal(view);
  if (dialog && !refusal) return `The scan is paused because its expected cost exceeds the original estimate. ${REQUOTE_DIALOG}`;
  const blocked = refusal ? ` It cannot be accepted now: ${refusal} The user can decline, or accept once that is resolved.` : "";
  const amount = refusal ? "" : " For accept, pass requote.revised as revised_amount.";
  return `The scan is paused because its expected cost exceeds the original estimate. ${REQUOTE_DECISION}${amount}${blocked}`;
}

// presented carries the prices of a held scan. Without it, a held scan reports them as unknown.
function scanResult(baseUrl: string, scan: Scan, page: FindingsPage = {}, presented: RequoteView | null = null, dialog = false): Record<string, unknown> {
  const done = scan.status === "completed" && Array.isArray(scan.findings);
  const held = scan.status === "awaiting_approval" ? (presented ?? presentRequote(scan.requote ?? {}, null)) : null;
  const running = !done && scan.status !== "failed" && !held;
  const all = done ? numberedFindings(scan) : [];
  const selected = selectFindings(all, page.severities);
  const offset = page.offset ?? 0;
  const shown = selected.slice(offset, offset + (page.limit ?? FINDINGS_PAGE));
  const more = Math.max(0, selected.length - offset - shown.length);
  return {
    scan_id: scan.id,
    ...scanLink(baseUrl, scan.id),
    status: scan.status === "completed" && !done ? "processing" : scan.status,
    repositories: scan.repositories ?? [],
    estimated_completion_seconds: running ? (scan.estimated_completion_seconds ?? SCAN_MINIMUM_SECONDS) : null,
    error: withFailureAction(scan).error ?? null,
    ...(held
      ? { requote: held.answer_pending && !presented ? requoteSummary(scan.requote ?? {}) : held, next: heldNext(scan, held, dialog) }
      : scan.requote
        ? { requote: requoteSummary(scan.requote) }
        : {}),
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

const SNIPPETS_LEFT_OUT = 'The code snippets and fixes are left out; call again with detail "full" to get them.';

function completedForTools(scan: Scan): Scan {
  return completedScan(scan, `secstant_wait with wait_id scan:${scan.id}`, "call secstant_scan_get with only scan_id to see the revised estimate");
}

function findingFields({ number, finding }: NumberedFinding, full: boolean): Record<string, unknown> {
  if (full) return { number, ...finding };
  return {
    number,
    severity: finding.severity,
    confidence: finding.confidence ?? null,
    title: finding.title,
    description: finding.description,
    recommendation: finding.recommendation ?? null,
    details: (finding.details ?? []).map((detail) => ({ file_path: detail.file_path, explanation: detail.explanation ?? null })),
  };
}

function findingResult(scan: Scan, number: number, full: boolean): Record<string, unknown> {
  const found = findingByNumber(scan.id, numberedFindings(completedForTools(scan)), number);
  return { scan_id: scan.id, ...findingFields(found, full), ...(full ? {} : { next: SNIPPETS_LEFT_OUT }) };
}

function findingsResult(scan: Scan, numbers: readonly number[], full: boolean): Record<string, unknown> {
  const all = numberedFindings(completedForTools(scan));
  const entries = [...new Set(numbers)].map((number) => findingFields(findingByNumber(scan.id, all, number), full));
  let count = 0;
  for (let size = 0; count < entries.length; count += 1) {
    size += JSON.stringify(entries[count]).length;
    if (count > 0 && size > FINDINGS_DETAIL_CHARS) break;
  }
  const remaining = entries.slice(count).map((entry) => entry.number);
  const next = [
    ...(remaining.length > 0 ? ["The reply reached its size limit: call secstant_scan_get again with findings set to remaining_findings."] : []),
    ...(full ? [] : [SNIPPETS_LEFT_OUT]),
  ];
  return {
    scan_id: scan.id,
    findings: entries.slice(0, count),
    remaining_findings: remaining,
    ...(next.length > 0 ? { next: next.join(" ") } : {}),
  };
}

function findingsPath(requested: string | undefined, scanId: string): string {
  const given = requested?.trim();
  if (!given) {
    const downloads = join(homedir(), "Downloads");
    return join(existsSync(downloads) ? downloads : homedir(), `secstant-${shortId(scanId)}-findings.md`);
  }
  const path = given.startsWith("~/") ? join(homedir(), given.slice(2)) : given;
  if (!isAbsolute(path)) throw new ToolError("invalid_argument", `${given} is not an absolute path`);
  if (![".md", ".json"].includes(extname(path).toLowerCase())) throw new ToolError("invalid_argument", `${given} does not end in .md or .json`);
  return resolve(path);
}

function saveFindings(path: string, text: string, overwrite: boolean): void {
  try {
    writeFileSync(path, text, { flag: overwrite ? "w" : "wx" });
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException;
    if (code === "EEXIST") throw new ToolError("file_exists", `${path} already exists, choose another path, or call again with overwrite true after the user agreed to replace it`);
    if (code === "ENOENT") throw new ToolError("write_failed", `the folder of ${path} does not exist`);
    throw new ToolError("write_failed", `cannot write ${path}: ${errorBody(error).message}`);
  }
}

async function waitForJob(
  service: ServiceClient,
  handle: JobHandle,
  timeoutSeconds: number | undefined,
  signal: AbortSignal,
  dialog: (scanId?: string) => boolean,
): Promise<Record<string, unknown>> {
  let waitId: string | undefined;
  let link: { scan_url?: string } = {};
  const timeout = AbortSignal.timeout(Math.min(timeoutSeconds ?? DEFAULT_WAIT_SECONDS, MAX_WAIT_SECONDS) * 1000);
  const combined = AbortSignal.any([signal, timeout]);
  let remaining: number | null = null;
  let answerQueued = false;
  let retryAt = 0;
  const onRateLimit = (until: number) => { retryAt = until; };
  try {
    const resolve = handle.kind === "scan" ? resolveScanId : resolveEstimateId;
    const id = await resolve(service, handle.id, combined);
    waitId = jobWaitId({ kind: handle.kind, id });
    if (handle.kind === "scan") link = scanLink(service.baseUrl, id);
    let held: Scan | null = null;
    const result =
      handle.kind === "scan"
        ? scanResult(
            service.baseUrl,
            (held = await waitForScan(service, id, {
              signal: combined,
              onRateLimit,
              onPoll: (scan) => {
                // A scan still waited on in this state has an answer queued. The hold is not part of its estimated time.
                answerQueued = scan.status === "awaiting_approval";
                remaining = answerQueued ? null : (scan.estimated_completion_seconds ?? SCAN_MINIMUM_SECONDS);
              },
            })),
            {},
            // An unreadable account or the wait's own deadline leaves the prices unknown. It does not turn a held scan into a running one.
            await heldRequote(service, held, combined, signal),
            dialog(id),
          )
        : estimateResult(
            await waitForEstimate(service, id, {
              signal: combined,
              onRateLimit,
              onPoll: (estimate) => {
                remaining = estimate.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS;
              },
            }),
            dialog(),
            recallEstimate(service.baseUrl, id)?.repository,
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
      ...link,
      estimated_completion_seconds: remaining,
      ...(answerQueued ? { answer_queued: true, next: `An answer to the revised estimate is queued and the service has not applied it yet. ${ACCEPT_DELAY} Call secstant_wait again.` } : {}),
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
    token: checkedToken(process.env.SECSTANT_GITHUB_TOKEN, "SECSTANT_GITHUB_TOKEN"),
    guidance: validateGuidance(args.guidance),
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
  const guidance = storedGuidance(service.baseUrl, remembered, `call secstant_estimate_cancel with estimate_id ${remembered.id}`);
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
        ...(guidance ? { guidance } : {}),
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
    ...(job.guidance ? { guidance: job.guidance } : {}),
    pin_team: true,
    ...(estimateId ? { estimate_id: estimateId } : {}),
    idempotency_key: idempotencyKey,
  };
}

function showsDialogs(server: McpServer, session: ServiceSession, unconfirmed?: string): boolean {
  return session.dialogsWork && canAskUser(server) && !(unconfirmed !== undefined && session.unconfirmedKeys.has(unconfirmed));
}

function scopeText(scope: readonly string[]): string {
  const shown = scope.slice(0, 5).join(", ");
  return scope.length > 5 ? `${shown} and ${scope.length - 5} more` : shown;
}

function scanQuestion(job: ResolvedJob, estimateId: string | undefined, estimate: Estimate | null): string {
  const cost = estimate?.status === "completed" ? costText(estimate.estimated_cost_usd, estimate.estimated_credits) : "-";
  return printable([
    `Start a paid scan of ${repositoryLabel(job.repository)} @ ${job.commitSha.slice(0, 12)}?`,
    estimateId ? `Estimated cost: ${cost === "-" ? "not available" : cost}.` : "Cost: not known without an estimate.",
    [
      `Account: ${job.account.company.name}.`,
      ...(job.baseSha ? [`Changes since: ${job.baseSha.slice(0, 12)}.`] : []),
      ...(job.scope.length > 0 ? [`Scope: ${scopeText(job.scope)}.`] : []),
    ].join(" "),
  ].join("\n"));
}

function estimatePending(job: ResolvedJob, estimate: Pick<Estimate, "id" | "estimated_completion_seconds">, reason: string, key: string | undefined): Record<string, unknown> {
  return {
    status: "estimate_pending",
    reason,
    estimate_id: estimate.id,
    wait_id: jobWaitId({ kind: "estimate", id: estimate.id }),
    ...resolvedFields(job),
    estimated_completion_seconds: estimate.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS,
    scan_arguments: scanArguments(job, estimate.id, key),
    next: "Call secstant_wait with wait_id until the estimate status is completed, then follow the `next` of its result.",
  };
}

function unansweredText(session: ServiceSession, answer: "closed" | "timeout"): string {
  return answer === "closed"
    ? "The confirmation dialog was closed without an answer."
    : `The confirmation dialog got no answer within ${Math.round(session.answerMs / 1000)} seconds.`;
}

async function unconfirmedScan(
  server: McpServer,
  session: ServiceSession,
  job: ResolvedJob,
  request: { key: string; submitted: boolean; estimateId?: string; estimate: Estimate | null; recover?: boolean; dialogNotShown?: boolean },
  call: { signal: AbortSignal; requestId: RequestId },
): Promise<Record<string, unknown> | null> {
  const { key, estimateId, estimate } = request;
  if (request.submitted || !showsDialogs(server, session)) return null;
  const prepared = { ...scanArguments(job, estimateId, key), ...(request.recover ? { recover: true } : {}) };
  const answered = session.unconfirmedKeys.get(key);
  if (request.dialogNotShown && answered) {
    if (answered === "declined") {
      throw new ToolError("confirmation_declined", "the user declined this scan in the confirmation dialog, so dialog_not_shown cannot start it. This call submitted and charged nothing.");
    }
    return {
      status: "not_started",
      reason: "The confirmation dialog for this scan already had an answer, so dialog_not_shown cannot start it. This call submitted and charged nothing.",
      scan_arguments: prepared,
      next: "Tell the user that the scan was not started and not charged. If they want the scan, call secstant_scan_start with scan_arguments and without dialog_not_shown to show the dialog again.",
    };
  }
  const answer = await askUser(server, scanQuestion(job, estimateId, estimate), { ...call, timeoutMs: session.answerMs });
  if (answer === "accepted") return null;
  if (answer === "unavailable") {
    session.dialogsWork = false;
    return {
      status: "confirmation_required",
      reason: "This client could not show the confirmation dialog. This call submitted and charged nothing.",
      scan_arguments: prepared,
      next: `In the conversation, ${estimateId ? COST_DECISION : UNPRICED_DECISION} Only after the user decided to start, call secstant_scan_start with scan_arguments.`,
    };
  }
  session.unconfirmedKeys.set(key, answer);
  const outcome = answer === "declined" ? "The user declined the scan." : unansweredText(session, answer);
  const question = answer !== "declined"
    ? "ask only whether to show the confirmation again"
    : estimateId
      ? "ask nothing else"
      : "offer to get the cost first with secstant_estimate_create";
  return {
    status: "not_started",
    reason: `${outcome} This call submitted and charged nothing.`,
    scan_arguments: prepared,
    next: [
      `Tell the user that the scan was not started and not charged, ${question}, and end your turn now.`,
      "Do not call secstant_scan_start again before they reply. If they then want the scan, call it with scan_arguments to show the dialog again.",
      ...(estimateId ? [`If they say they do not want the scan, call secstant_estimate_cancel with estimate_id ${estimateId}.`] : []),
    ].join(" "),
  };
}

async function unconfirmedAccept(
  server: McpServer,
  session: ServiceSession,
  scan: Scan,
  view: RequoteView,
  account: string,
  dialogNotShown: boolean | undefined,
  call: { signal: AbortSignal; requestId: RequestId },
): Promise<{ reason: string; next: string } | null> {
  if (!showsDialogs(server, session)) return null;
  const answered = session.unconfirmedKeys.get(scan.id);
  if (dialogNotShown && answered) {
    if (answered === "declined") {
      throw new ToolError("confirmation_declined", "the user did not confirm this accept in the confirmation dialog, so dialog_not_shown cannot send it. No answer was sent.");
    }
    return {
      reason: "The confirmation dialog for this accept already had an answer, so dialog_not_shown cannot send it. No answer was sent.",
      next: "Tell the user that no answer was sent and that the scan is still paused. If they want to accept, call secstant_scan_requote with the same arguments and without dialog_not_shown to show the dialog again.",
    };
  }
  const question = printable([
    `Accept the revised estimate of the paid scan of ${repositoriesText(scan) || shortId(scan.id)}?`,
    `Revised estimate: ${amountText(view.revised, view.unit)}. Original estimate: ${amountText(view.original, view.unit)}.`,
    `Account: ${account}. Declining keeps the scan paused.`,
  ].join("\n"));
  const answer = await askUser(server, question, { ...call, timeoutMs: session.answerMs });
  if (answer === "accepted") return null;
  if (answer === "unavailable") {
    session.dialogsWork = false;
    return { reason: "This client could not show the confirmation dialog. No answer was sent.", next: heldNext(scan, view, false) };
  }
  session.unconfirmedKeys.set(scan.id, answer);
  return {
    reason: `${answer === "declined" ? "The user did not confirm the accept." : unansweredText(session, answer)} No answer was sent.`,
    next: [
      `Tell the user that no answer was sent and that the scan is still paused, ${answer === "declined" ? "ask whether to stop the scan or leave it paused" : "ask only whether to show the confirmation again"}, and end your turn now.`,
      "Do not call secstant_scan_requote again before they reply. Send decline only if they say to stop the scan. If they want to accept, call it again with the same arguments to show the dialog again.",
    ].join(" "),
  };
}

export function registerServiceTools(server: McpServer, session: ServiceSession): void {
  server.registerTool(
    "secstant_account",
    {
      title: "Show or switch account",
      description:
        "Show the signed-in Secstant user: account, role, permissions, credits, the scan cost limit, whether the plan requires an estimate before a scan, and the teams with their ids. The first call opens the sign-in page in the user's browser when no sign-in is stored. With `account`, signs in to that one of the user's accounts, or moves the sign-in to it. Use it after account_required, with the account the user chose.",
      inputSchema: {
        account: z.string().optional().describe("Name of the Secstant account to use, when the user has several"),
      },
    },
    (args) =>
      session.run(async (context) => {
        const wanted = args.account?.trim();
        const unchecked = wanted ? await context.serviceAuth().useAccount(wanted) : null;
        if (unchecked) context.warn(unchecked);
        const service = await context.service();
        const [account, teams] = await Promise.all([service.account(), service.teams()]);
        const summary = accountSummary(serviceLabel(service.baseUrl), account, teams, context.serviceAuth(service.baseUrl).stored()?.user ?? null);
        const { id, name, accountRole: role, portalUrl } = account.company;
        return { ...summary, account: { id, name, role, account_page_url: portalUrl } };
      }),
  );

  server.registerTool(
    "secstant_estimate_create",
    {
      title: "Estimate scan cost",
      description:
        "Price a scan of a GitHub repository through the Secstant service without starting the scan. The price comes from the sizes of the repository's source files and takes about 60 seconds. With deep_estimate true, or with base or base_last_scan, the service builds the repository, which is more exact and takes about 20 minutes or more. Returns estimate_id, wait_id (estimate:<id>) and scan_arguments. Pass wait_id to secstant_wait until status is completed, then follow the `next` of its result. It has the cost, in credits for a credit-billed account and in USD otherwise. The scan must use the estimate's exact commit, base, scope and team, which scan_arguments carry. If the user decides not to scan, call secstant_estimate_cancel. The estimate is pending until then and no other estimate or scan starts. secstant_scan_start creates a required estimate by itself, so call this tool only to learn the cost before deciding to scan.",
      inputSchema: jobInput,
      annotations: { openWorldHint: true },
    },
    (args, { signal }) =>
      session.run(async (context) => {
        const input = jobInputOf(args);
        await requireMinimumVersion(cliVersion());
        const { job, service } = await prepareJob(await context.service(), input, signal);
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
      title: "Show estimate",
      description:
        "Show an estimate: status (processing, completed or failed), estimated cost in credits for a credit-billed account and in USD otherwise, estimated scan time, and when it failed its error with the action to take.",
      inputSchema: { estimate_id: z.string().min(1).describe("Full estimate ID or unique prefix from recent history") },
      annotations: { readOnlyHint: true },
    },
    (args, extra) =>
      session.run(async (context) => {
        const service = await context.service();
        const id = await resolveEstimateId(service, args.estimate_id, extra.signal);
        return estimateResult(await service.getEstimate(id, { signal: extra.signal }), showsDialogs(server, session), recallEstimate(service.baseUrl, id)?.repository);
      }),
  );

  server.registerTool(
    "secstant_estimate_cancel",
    {
      title: "Cancel pending estimate",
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
      title: "Start a paid scan",
      description:
        "Scan a GitHub repository for security vulnerabilities through the Secstant service. The scan is charged to the user's account. When the client can show dialogs, the tool asks the user to confirm before it submits, and returns not_started when they did not. Otherwise it asks nothing, so get the user's decision in the conversation first. The service refuses a scan the account's credits, spend limits or cost limit do not allow. " +
        "When the service requires an estimate and estimate_id is absent, or the estimate has not completed, returns estimate_pending. Wait for the quote and follow the `next` of its result. " +
        "When ready to submit, a call without an idempotency_key returns ready_to_start with pinned scan_arguments and a key, without submitting or charging anything. Follow its `next` to submit them. A caller that already has a key can supply it directly. " +
        "An accepted scan returns scan_id and wait_id. After submission_unknown, reuse the returned scan_arguments. If the response was lost or cancelled, use the original pinned scan_arguments with recover: true.",
      inputSchema: {
        ...jobInput,
        pin_team: z.boolean().optional().describe("Require the exact team ID in team, or no team if omitted. Keep this field from scan_arguments."),
        recover: z.boolean().optional().describe("Replay the original scan request after an uncertain submission. Keep its account ID and idempotency key."),
        account_id: z.string().min(1).optional().describe("Account ID from scan_arguments. Keep it on retries so a change of account is detected."),
        estimate_id: z.string().optional().describe("Full ID or unique prefix of a completed estimate for the same repository, commit, base, scope and team"),
        idempotency_key: z.string().optional().describe("UUID for this scan. Keep it across retries. Omit it to receive one before submission"),
        dialog_not_shown: z.boolean().optional().describe("Only after a not_started result, when the user says that no dialog appeared. Starts nothing after a dialog for the same idempotency_key had an answer"),
      },
      annotations: { openWorldHint: true },
    },
    (args, { signal, requestId }) =>
      session.run(async (context) => {
        const input = jobInputOf(args);
        await requireMinimumVersion(cliVersion());
        const given = validateIdempotencyKey(args.idempotency_key, args.recover, args.account_id);
        // Earlier versions pinned the account, key and commit but omitted pin_team.
        const legacyPrepared = args.account_id !== undefined && given !== undefined && isObjectId(args.ref ?? "");
        const { job, service } = await prepareJob(await context.service(), {
          ...input,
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
            return estimatePending(job, created, `An estimate is required before this scan: ${estimateReasonText(requirement)}.`, given);
          }
        }

        const remembered = estimateId ? recallEstimate(service.baseUrl, estimateId) : null;
        const attempt = remembered?.state === "pending" ? remembered.scanAttempt : undefined;
        const key = given ?? attempt?.key;
        const submitted = key !== undefined && knownIdempotencyKey(service.baseUrl, key);
        const { estimate, unfinished } = estimateId
          ? await estimateForScan(service, estimateId, { submitted, recover: args.recover, signal })
          : { estimate: null, unfinished: false };
        if (estimate && unfinished) {
          return estimatePending(job, estimate, "The estimate of this scan has not completed. This call submitted and charged nothing.", key);
        }

        if (!given) {
          if (attempt && attempt.accountId !== job.account.company.id) {
            throw new ToolError("account_mismatch", "This scan was submitted under a different account. Switch back before retrying.");
          }
          const prepared = scanArguments(job, estimateId, attempt?.key);
          return {
            status: "ready_to_start",
            ...resolvedFields(job),
            scan_arguments: prepared,
            recovery_arguments: { ...prepared, recover: true },
            next: `This call submitted and charged nothing. ${
              showsDialogs(server, session)
                ? `Call secstant_scan_start with scan_arguments. ${DIALOG_DECISION}`
                : `Unless the user already decided to start this charged scan, ${estimateId ? COST_DECISION : UNPRICED_DECISION} If the user decides to start, call secstant_scan_start with scan_arguments.`
            } If that call is cancelled or its response is lost, call secstant_scan_start with recovery_arguments.`,
          };
        }
        const unconfirmed = await unconfirmedScan(
          server,
          session,
          job,
          { key: given, submitted, estimateId, estimate, recover: args.recover, dialogNotShown: args.dialog_not_shown },
          { signal, requestId },
        );
        if (unconfirmed) return unconfirmed;
        const retry = "use the same account" + (job.token ? " and the same GitHub token in SECSTANT_GITHUB_TOKEN" : "")
          + ", then call secstant_scan_start with the returned scan_arguments to recover the same scan";
        const accepted = await submitScan(service, job, estimateId, given, retry, signal, { ...scanArguments(job, estimateId, given), recover: true });
        if (estimateId) markEstimateUsed(service.baseUrl, estimateId, accepted.id);
        const link = scanLink(service.baseUrl, accepted.id);
        return {
          scan_id: accepted.id,
          ...link,
          wait_id: jobWaitId({ kind: "scan", id: accepted.id }),
          status: "running",
          replayed: accepted.replayed === true,
          idempotency_key: given,
          estimate_id: estimateId ?? null,
          ...resolvedFields(job),
          team_id: accepted.team_id === undefined ? job.teamId : accepted.team_id,
          estimated_completion_seconds: scanSeconds(accepted, estimate),
          next: `Before you call another tool, write to the user that the scan started, that it continues on the Secstant service if this session ends, and that they can ${link.scan_url ? "follow it at scan_url or " : ""}ask for it later by its scan_id. Then call secstant_wait with wait_id until status is completed or failed, then secstant_scan_get for the findings. If it returns awaiting_approval, follow the \`next\` of that result.`,
        };
      }),
  );

  server.registerTool(
    "secstant_scan_list",
    {
      title: "List scans",
      description: "List the scans of the user's account, newest first: id, status, repository, commit, cost, team and who started it. A scan with status awaiting_approval is paused for a decision on its revised estimate: secstant_scan_get shows the prices. The service returns no total count.",
      inputSchema: {
        status: z.enum(["pending", "processing", "awaiting_approval", "completed", "failed"]).optional().describe("Only scans with this status"),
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
            ...(scan.requote ? { requote: requoteSummary(scan.requote) } : {}),
          })),
        };
      }),
  );

  server.registerTool(
    "secstant_scan_get",
    {
      title: "Show scan and findings",
      description:
        `Show a scan. A completed scan returns its finding counts by severity and its findings ${FINDINGS_PAGE} at a time, most severe first (number, severity, confidence, title, files). offset and limit page through them, severity narrows them, and more_findings says how many are left. Pass \`finding\` to get one finding, or \`findings\` to get several in one call: description, recommendation and the explanation of each place it is in. A reply with several findings stops at a size limit and lists the numbers left in remaining_findings. With detail "full" it also returns the code snippets and fixes. Findings are numbered by severity, then confidence, within the scan. The service gives them no ids and no line numbers. A failed scan carries its error with the action to take. A scan with status awaiting_approval is paused for a decision on its revised estimate: it carries \`requote\` with the original and the revised estimate, in credits for a credit-billed account and in USD otherwise, and a \`next\` to follow.`,
      inputSchema: {
        scan_id: z.string().min(1).describe("Full scan ID or unique prefix from recent history"),
        severity: z.array(z.string()).optional().describe("Only findings of these severities"),
        limit: z.number().int().min(1).max(MAX_FINDINGS_PAGE).optional().describe(`Number of findings (default ${FINDINGS_PAGE})`),
        offset: z.number().int().min(0).optional().describe("Skip this many findings"),
        finding: z.number().int().min(1).optional().describe("Finding number from the list"),
        findings: z.array(z.number().int().min(1)).min(1).max(MAX_FINDINGS_PAGE).optional().describe("Several finding numbers from the list. Not together with finding"),
        detail: z.enum(["concise", "full"]).optional().describe("With `finding` or `findings`: concise (default) leaves out code snippets and fixes"),
      },
      annotations: { readOnlyHint: true },
    },
    (args, extra) =>
      session.run(async (context) => {
        if (args.finding !== undefined && args.findings) throw new ToolError("invalid_argument", "give finding or findings, not both");
        const service = await context.service();
        const id = await resolveScanId(service, args.scan_id, extra.signal);
        const scan = await service.getScan(id, { signal: extra.signal });
        if (args.findings) return findingsResult(scan, args.findings, args.detail === "full");
        if (args.finding === undefined) {
          return scanResult(service.baseUrl, scan, { severities: args.severity, limit: args.limit, offset: args.offset }, await heldRequote(service, scan, extra.signal), showsDialogs(server, session, id));
        }
        return findingResult(scan, args.finding, args.detail === "full");
      }),
  );

  server.registerTool(
    "secstant_scan_requote",
    {
      title: "Answer a revised estimate",
      description:
        "Answer the revised estimate of a scan that is paused with status awaiting_approval. accept resumes the scan and charges it up to the revised estimate. decline stops the scan without a charge and cannot be undone. When the client can show dialogs, calling it with accept is how the user is asked: the tool shows them both prices, sends the accept only when they confirm, and returns not_sent when they did not. Otherwise it asks nothing, so call it only after the user was shown both prices and decided. It never asks before a decline: send one only when the user said to stop the scan. " +
        "accept needs revised_amount: the `revised` number from the scan's `requote` that the user agreed to. The tool sends nothing when it differs from the current revised estimate, or when the estimate cannot be accepted because of the scan cost limit or the account's credits. " +
        "The service applies the answer after this call returns: pass wait_id to secstant_wait to learn what became of it. If the scan returns to awaiting_approval, the answer was not applied and its `requote.notice` may say why.",
      inputSchema: {
        scan_id: z.string().min(1).describe("Full scan ID or unique prefix from recent history"),
        answer: z.enum(["accept", "decline"]).describe("The user's decision"),
        revised_amount: z.number().optional().describe("With accept: requote.revised of the scan, in the unit of requote.unit, as shown to the user"),
        dialog_not_shown: z.boolean().optional().describe("Only after a not_sent result, when the user says that no dialog appeared. Sends nothing after a dialog for this scan had an answer"),
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    },
    (args, extra) =>
      session.run(async (context) => {
        const client = await context.service();
        const accept = args.answer === "accept";
        // An accept is charged: the account read, the scan read and the answer go out under one account.
        // A decline needs no account read, which fails when the billing service is down.
        const bound = accept ? await client.bindAccount(extra.signal) : null;
        const service = bound?.client ?? client;
        const id = await resolveScanId(service, args.scan_id, extra.signal);
        const scan = await service.getScan(id, { signal: extra.signal });
        const waitId = jobWaitId({ kind: "scan", id });
        if (scan.status !== "awaiting_approval") {
          throw new ToolError("not_awaiting_approval", `The scan is not waiting for a decision on a revised estimate (status ${scan.status}).`, null, { scan_id: id, wait_id: waitId });
        }
        const queuedNext = `Call secstant_wait with wait_id ${waitId} to learn what became of the answer, and again while it returns running. ${ACCEPT_DELAY}`;
        if (!scanHeld(scan)) {
          return { answer: "not_sent", wait_id: waitId, ...scanResult(service.baseUrl, scan), next: `An answer is already queued. It may not be this one. ${queuedNext}` };
        }
        if (bound) {
          const presented = await presentHeld(service, scan, bound.account.company, extra.signal);
          const refusal = acceptRefusal(presented);
          if (refusal) return { answer: "not_sent", reason: refusal, wait_id: waitId, ...scanResult(service.baseUrl, scan, {}, presented) };
          if (args.revised_amount === undefined) {
            throw new ToolError("revised_amount_required", "accept needs revised_amount: the `revised` number of the scan's requote that the user agreed to. Nothing was sent.", null, {
              scan_id: id,
              requote: presented,
            });
          }
          if (!sameAmount(args.revised_amount, presented)) {
            throw new ToolError("revised_amount_mismatch", "revised_amount is not the scan's current revised estimate. Nothing was sent. Show the user the prices of `requote` and ask again.", null, {
              scan_id: id,
              requote: presented,
            });
          }
          const unconfirmed = await unconfirmedAccept(server, session, scan, presented, bound.account.company.name, args.dialog_not_shown, extra);
          if (unconfirmed) return { answer: "not_sent", wait_id: waitId, ...scanResult(service.baseUrl, scan, {}, presented), ...unconfirmed };
        }
        extra.signal.throwIfAborted();
        // No signal: a cancellation after dispatch would leave the outcome unknown.
        const sent = await sendRequoteAnswer(service, id, args.answer);
        if (sent.outcome === "queued") {
          return { answer: "queued", wait_id: waitId, ...scanResult(service.baseUrl, sent.scan), next: queuedNext };
        }
        const result = scanResult(service.baseUrl, sent.scan, {}, await heldRequote(service, sent.scan, extra.signal), showsDialogs(server, session, id));
        if (sent.outcome === "refused") return { answer: "not_sent", reason: sent.reason, wait_id: waitId, ...result };
        const next = scanHeld(sent.scan)
          ? "No answer is queued: it was not recorded, or the service dropped it. It is safe to call secstant_scan_requote again."
          : sent.scan.status === "awaiting_approval"
            ? `An answer is queued. It could not be confirmed as this one. ${queuedNext}`
            : sent.scan.status === "failed" || sent.scan.status === "completed"
              ? "The scan is no longer waiting for a decision. Tell the user how it ended."
              : `The user's answer was not confirmed and the scan is running, so it may be charged. Tell the user, then call secstant_wait with wait_id ${waitId}.`;
        return { answer: "unconfirmed", reason: sent.reason, wait_id: waitId, ...result, next };
      }),
  );

  server.registerTool(
    "secstant_findings_save",
    {
      title: "Save findings to a file",
      description:
        "Write the findings of a completed scan to a file on this computer, in full with code snippets and fixes, without returning them. Returns the path of the file: tell it to the user. An existing file is kept unless overwrite is true.",
      inputSchema: {
        scan_id: z.string().min(1).describe("Full scan ID or unique prefix from recent history"),
        path: z.string().optional().describe("Absolute path, or one starting with ~/, ending in .md for Markdown or .json for JSON (default: a Markdown file in the user's Downloads folder, or home folder without one)"),
        severity: z.array(z.string()).optional().describe("Only findings of these severities"),
        overwrite: z.boolean().optional().describe("Replace an existing file. Only after the user agreed"),
      },
    },
    (args, extra) =>
      session.run(async (context) => {
        const service = await context.service();
        const id = await resolveScanId(service, args.scan_id, extra.signal);
        const scan = completedForTools(await service.getScan(id, { signal: extra.signal }));
        const path = findingsPath(args.path, scan.id);
        const format = extname(path).toLowerCase() === ".json" ? "json" : "md";
        extra.signal.throwIfAborted();
        saveFindings(path, printable(findingsFileText(scan, format, args.severity)), args.overwrite === true);
        return { scan_id: scan.id, file: path, format, findings: selectFindings(numberedFindings(scan), args.severity).length };
      }),
  );

  const waitDescription = `Block until the scan or estimate behind a wait_id (scan:<id> or estimate:<id>) ends, a scan is paused for a decision on its revised estimate (status awaiting_approval), or timeout_seconds (default ${DEFAULT_WAIT_SECONDS}) passes. On timeout after ID resolution it returns status running and the full wait_id to pass again. When retry_after_seconds is present, wait at least that long before resuming. If a prefix lookup times out, retry with the full ID or a longer timeout. The service is polled every 15 seconds. An estimate typically takes 60 seconds, or 1200 with deep_estimate or a base, and a scan at least 1800.`;
  const waitInput = (poc: boolean) => ({
    wait_id: z.string().min(1).describe(`scan:<id> or estimate:<id>, with a full ID or a unique prefix from recent history${poc ? ", or poc:<id> with one or more full PoC job ids separated by commas" : ""}`),
    timeout_seconds: z.number().int().min(1).max(MAX_WAIT_SECONDS).optional().describe(`Wait limit in seconds (default ${DEFAULT_WAIT_SECONDS})`),
  });
  const waitTool = server.registerTool(
    "secstant_wait",
    {
      title: "Wait for scan or estimate",
      description: waitDescription,
      inputSchema: waitInput(false),
      annotations: { readOnlyHint: true },
    },
    (args, extra) =>
      session.run(async (context) => {
        const poc = parsePocWaitId(args.wait_id);
        if (poc) {
          const seconds = Math.min(args.timeout_seconds ?? DEFAULT_WAIT_SECONDS, MAX_WAIT_SECONDS);
          return waitForPocJobs(await context.service(), poc, seconds, extra.signal, session.pocPollMs);
        }
        return waitForJob(await context.service(), parseJobWaitId(args.wait_id, session.pocGate.open), args.timeout_seconds, extra.signal, (scanId) => showsDialogs(server, session, scanId));
      }),
  );
  session.pocGate.onChange((open) => waitTool.update({ description: open ? waitDescription + POC_WAIT_TEXT : waitDescription, paramsSchema: waitInput(open) }));

  registerPocTools(server, session);
  registerPocIssueTools(server, session);
}
