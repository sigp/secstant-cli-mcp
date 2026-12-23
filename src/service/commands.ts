import { closeSync, existsSync, fstatSync, openSync, readSync, rmSync, statSync, writeFileSync, writeSync, type Stats } from "node:fs";
import { checkedToken } from "./github-token";
import { resolve } from "node:path";
import { ToolError, UsageError, annotated, errorBody, errorText } from "../kernel/errors";
import { errorMessageOf } from "../kernel/http";
import { cliVersion, type CommandGroup, type CommandInput, type CommandSpec, type OptionSpecs } from "../kernel/framework";
import { serve } from "../kernel/mcp";
import { clamp } from "../kernel/motion";
import {
  formatDuration,
  formatTimestamp,
  motionText,
  printable,
  progressBar,
  progressView,
  renderKeyValues,
  renderTable,
  serverTimestamp,
  styled,
  type PanelLine,
} from "../kernel/output";
import {
  accountSummary,
  accountText,
  billingEntry,
  costText,
  jobFailureSentence,
  jobFailureText,
  newIdempotencyKey,
  withFailureAction,
  type Estimate,
  type LatestEstimate,
  type RequoteAnswer,
  type Scan,
  type ServiceClient,
} from "./api";
import { serviceLabel, type ServiceAuth } from "./auth";
import { ServiceContext, serviceArguments } from "./context";
import {
  countsText,
  completedScan,
  findingByNumber,
  findingFiles,
  findingText,
  findingsFileText,
  numberedFindings,
  repositoriesText,
  selectFindings,
  severityCounts,
} from "./findings";
import { invalid, repositoryLabel } from "./github";
import {
  ESTIMATE_TYPICAL_SECONDS,
  MAX_GUIDANCE_BYTES,
  scanCreatedDate,
  WAIT_OUTAGE_LIMIT_MS,
  cancelPendingEstimate,
  estimateForScan,
  estimateReasonText,
  estimateRequirement,
  findPendingEstimate,
  knownIdempotencyKey,
  markEstimateUsed,
  recallEstimate,
  recallScan,
  resolveEstimateId,
  resolveScanId,
  rememberEstimate,
  rememberScan,
  prepareJob,
  scanHeld,
  scanSeconds,
  scanSettled,
  sendRequoteAnswer,
  shortId,
  storedGuidance,
  submitEstimate,
  submitScan,
  validateGuidance,
  validateIdempotencyKey,
  waitForEstimate,
  waitForScan,
  type JobInput,
  type RememberedJob,
  type ResolvedJob,
} from "./jobs";
import { SERVICE_MCP_INSTRUCTIONS, ServiceSession, registerServiceTools } from "./mcp";
import {
  CLIENT_IDS,
  addToClaudeCode,
  clientCommands,
  clientSelection,
  detectClients,
  installClients,
  installText,
  installedExecutable,
  mcpConfiguration,
  mcpLaunch,
  pickClients,
  removalLine,
  removeClients,
  removeExecutable,
  removeFromClaudeCode,
  type ClientId,
  type InstallResult,
  type RemovalResult,
} from "./mcp-install";
import { configDir, pocAccess, readSignIn, storedServices } from "./credentials";
import { ACCEPT_DELAY, CANNOT_ANSWER, acceptRefusal, acceptResult, amountText, heldRequote, presentHeld, presentRequote, requoteOutcomeText, scanListView, scanView, type RequoteView } from "./requote";
import { requireMinimumVersion, update } from "./update";
import { pocCommands, refreshAccessFlags, pocFlag } from "./poc-commands";
import { pocIssueCommands } from "./poc-issues-commands";

type CheckStatus = "ok" | "warn" | "fail";

interface Check {
  name: string;
  status: CheckStatus;
  detail: string;
}

const HEALTH_TIMEOUT_MS = 10_000;
const EXIT_FAILED = 1;
const EXIT_SIGN_IN_REQUIRED = 3;
// The command ended on a scan that is paused until someone answers its revised estimate.
const EXIT_NEEDS_DECISION = 4;
const NEEDS_DECISION_HINT = "Exit code: 4 when the scan is paused for a decision on a revised estimate. `scan accept` or `scan decline` answers it.";
const SIGN_IN_HINT = "run: secstant login";

const JOB_OPTIONS: OptionSpecs = {
  ref: { type: "string", description: "Branch, tag or full commit SHA (default: the default branch)", valueName: "ref" },
  scope: { type: "string", multiple: true, description: "Repository path to scan (repeatable or comma-separated, default: the whole repository)", valueName: "path" },
  base: { type: "string", description: "Scan only the changes since this branch, tag or full commit SHA", valueName: "ref" },
  "base-last-scan": { type: "boolean", description: "Scan only the changes since the account's last completed scan of the repository" },
  team: { type: "string", description: "Team name or id, required when you are in several teams", valueName: "team" },
  token: { type: "string", description: "GitHub token for a private repository (default: SECSTANT_GITHUB_TOKEN)", valueName: "token" },
  wait: { type: "boolean", description: "Wait until it ends" },
  "deep-estimate": { type: "boolean", description: "Price the scan by building the repository: more exact, about 20 minutes or more" },
  "guidance-file": { type: "string", description: "File with guidance for the review: documentation, invariants, threat model (at most 16384 bytes, sent with the scan only)", valueName: "path" },
};

const PAGING_OPTIONS: OptionSpecs = {
  limit: { type: "string", description: "Number of rows (default 20, at most 100)", valueName: "n" },
  offset: { type: "string", description: "Skip this many rows", valueName: "n" },
};


const SCAN_STATUSES = ["pending", "processing", "awaiting_approval", "completed", "failed"];
const SEVERITY_OPTION = { type: "string", multiple: true, description: "Only findings of these severities (repeatable or comma-separated)", valueName: "level" } as const;

async function showAccount(context: ServiceContext): Promise<void> {
  const service = await context.service();
  const [account, teams] = await Promise.all([service.account(), service.teams()]);
  const signedIn = context.serviceAuth(service.baseUrl).stored()?.user ?? null;
  const label = serviceLabel(service.baseUrl);
  context.output(accountSummary(label, account, teams, signedIn), () => accountText(label, account, teams, signedIn));
}

const authCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["login"],
    summary: "Sign in to Secstant with your Sigma Prime account",
    details: [
      "Opens the sign-in page in the browser and stores the sign-in.",
      "With several Secstant accounts, the command asks which one. --account or SECSTANT_ACCOUNT names it.",
    ].join("\n"),
    options: {
      "client-id": { type: "string", description: "WorkOS client ID of the Secstant sign-in", valueName: "id", hidden: true },
      account: { type: "string", description: "Secstant account to sign in to, when you have several", valueName: "name" },
      "no-browser": { type: "boolean", description: "Print the sign-in address without opening a browser" },
    },
    positionals: { max: 0 },
    async run(context, input) {
      const { baseUrl } = context.resolveService();
      const before = readSignIn(baseUrl);
      await context
        .serviceAuth(baseUrl)
        .signIn(context.terminalSignIn({ openBrowser: !input.flag("no-browser"), completed: undefined }));
      await refreshAccessFlags(context).catch((error) => {
        if (pocAccess(before) && before?.user.id === readSignIn(baseUrl)?.user.id) {
          context.warn(`could not check the PoC access of this sign-in (${errorText(error)}), run secstant login again to check it`);
        }
      });
      await showAccount(context);
    },
  },
  {
    path: ["logout"],
    summary: "Remove the stored sign-in and end its session",
    positionals: { max: 0 },
    async run(context) {
      const { baseUrl } = context.resolveService();
      const result = await context.serviceAuth(baseUrl).signOut();
      if (result.removed && !result.tokensRemoved) {
        context.warn("the tokens of this sign-in could not be removed from the OS keychain (service name: secstant)");
      }
      context.output(
        { service: serviceLabel(baseUrl), signed_out: result.removed, session_ended: result.sessionEnded, tokens_removed: result.tokensRemoved },
        () => {
          if (!result.removed) return `No stored sign-in for ${serviceLabel(baseUrl)}.`;
          return result.sessionEnded
            ? `Signed out of ${serviceLabel(baseUrl)}.`
            : `Signed out of ${serviceLabel(baseUrl)}. The session could not be ended and may stay active until it expires.`;
        },
      );
    },
  },
  {
    path: ["whoami"],
    summary: "Show the signed-in user, account, credits and teams",
    positionals: { max: 0 },
    async run(context) {
      await showAccount(context);
    },
  },
];

function failure(name: string, error: unknown): Check {
  return { name, status: "fail", detail: errorBody(error).message };
}

async function reachable(baseUrl: string, userAgent: string): Promise<Check> {
  const url = `${baseUrl}/health`;
  try {
    const response = await fetch(url, {
      headers: { Accept: "application/json", "User-Agent": userAgent },
      signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
    });
    await response.body?.cancel().catch(() => undefined);
    return response.ok
      ? { name: "service", status: "ok", detail: serviceLabel(baseUrl) }
      : { name: "service", status: "fail", detail: `${serviceLabel(baseUrl, url)} answered HTTP ${response.status}` };
  } catch (error) {
    return { name: "service", status: "fail", detail: `cannot reach ${serviceLabel(baseUrl, url)}: ${errorBody(error).message}` };
  }
}

async function renewal(auth: ServiceAuth): Promise<{ check: Check; usable: boolean }> {
  try {
    if (await auth.renew()) {
      const expiry = await auth.accessExpiry();
      const left = expiry ? `, valid for ${formatDuration(expiry - Date.now())}` : "";
      return { check: { name: "renewal", status: "ok", detail: `renewed${left}` }, usable: true };
    }
    const detail = auth.stored()
      ? `the tokens of this sign-in are missing from the OS keychain, ${SIGN_IN_HINT}`
      : `the sign-in service refused to renew the sign-in and it was removed, ${SIGN_IN_HINT}`;
    return { check: { name: "renewal", status: "fail", detail }, usable: false };
  } catch (error) {
    return { check: failure("renewal", error), usable: true };
  }
}

async function accountChecks(client: ServiceClient): Promise<Check[]> {
  try {
    const { company } = await client.account();
    const [name, detail] = billingEntry(company);
    return [
      { name: "account", status: "ok", detail: `${company.name}, ${company.accountRole}` },
      { name, status: company.credits && company.credits.availableCredits <= 0 ? "warn" : "ok", detail },
    ];
  } catch (error) {
    return [failure("account", error)];
  }
}

const statusCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["status"],
    summary: "Check the service, the stored sign-in, its renewal, the account and its credits",
    details: [
      "Does not start a sign-in.",
      "Exit code: 0 when every check passes, 3 when only the sign-in is missing, 1 otherwise.",
    ].join("\n"),
    positionals: { max: 0 },
    async run(context) {
      const { baseUrl } = context.resolveService();
      const { auth, client } = context.storedSignInOnly();
      const checks: Check[] = [await reachable(baseUrl, context.userAgent)];
      const signIn = auth.stored();
      if (signIn) {
        const tokens = signIn.tokens === "keychain" ? "the OS keychain" : "credentials.json";
        checks.push({ name: "sign-in", status: "ok", detail: `${signIn.user.email ?? signIn.user.id}, tokens in ${tokens}` });
        const renewed = await renewal(auth);
        checks.push(renewed.check);
        if (renewed.usable) checks.push(...(await accountChecks(client)));
      } else {
        checks.push({ name: "sign-in", status: "fail", detail: `not signed in, ${SIGN_IN_HINT}` });
      }
      const failed = checks.filter((check) => check.status === "fail");
      context.output({ service: serviceLabel(baseUrl), ok: failed.length === 0, checks }, () =>
        renderTable(checks, [
          { header: "check", value: (check) => check.name },
          { header: "status", value: (check) => check.status },
          { header: "detail", value: (check) => check.detail, maxWidth: 200 },
        ]),
      );
      if (failed.length === 0) return 0;
      return !signIn && failed.length === 1 ? EXIT_SIGN_IN_REQUIRED : EXIT_FAILED;
    },
  },
];

interface Guidance {
  text: string;
  path?: string;
}

function unreadableReason(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  if (code === "ENOENT") return "it does not exist";
  if (code === "EACCES" || code === "EPERM") return "permission denied";
  if (code === "EISDIR") return "it is a directory";
  return code ?? errorMessageOf(error);
}

function readHead(path: string, limit: number): { bytes: Uint8Array; size: number | null } {
  const fd = openSync(path, "r");
  try {
    const buffer = Buffer.alloc(limit);
    let length = 0;
    while (length < limit) {
      const read = readSync(fd, buffer, length, limit - length, null);
      if (read === 0) break;
      length += read;
    }
    const stats = fstatSync(fd);
    return { bytes: buffer.subarray(0, length), size: stats.isFile() ? stats.size : null };
  } finally {
    closeSync(fd);
  }
}

function readGuidanceFile(input: CommandInput): Guidance | undefined {
  const given = input.string("guidance-file");
  if (given === undefined) return undefined;
  const path = resolve(given);
  // Stdin and other device paths can't be read again by a printed command, even when they stat as a redirected file.
  if (/^\/(dev|proc)\//.test(path)) throw invalid(`cannot read the guidance file ${path}: it is not a regular file`);
  let stats: Stats;
  try {
    stats = statSync(path);
  } catch (error) {
    throw invalid(`cannot read the guidance file ${path}: ${unreadableReason(error)}`);
  }
  if (stats.isDirectory()) throw invalid(`cannot read the guidance file ${path}: it is a directory`);
  // Printed commands read the file again later, which a pipe, a terminal or a device can't do, and opening one can block.
  if (!stats.isFile()) throw invalid(`cannot read the guidance file ${path}: it is not a regular file`);
  // A few bytes past the limit (room for a BOM) are enough to refuse a huge file without reading it whole.
  const limit = MAX_GUIDANCE_BYTES + 5;
  let head: { bytes: Uint8Array; size: number | null };
  try {
    head = readHead(path, limit);
  } catch (error) {
    throw invalid(`cannot read the guidance file ${path}: ${unreadableReason(error)}`);
  }
  if (head.bytes.length === limit) {
    throw invalid(`the guidance file ${path} is ${head.size ?? `more than ${MAX_GUIDANCE_BYTES}`} bytes and at most ${MAX_GUIDANCE_BYTES} are accepted, shorten it`);
  }
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(head.bytes);
  } catch {
    throw invalid(`cannot read the guidance file ${path}: it is not UTF-8 text`);
  }
  const text = validateGuidance(decoded, `the guidance file ${path}`);
  return text === undefined ? undefined : { text, path };
}

function cancelCommand(baseUrl: string, id: string): string {
  return ["secstant", "estimate", "cancel", id, ...serviceArguments(baseUrl)].map(commandArgument).join(" ");
}

function rememberedGuidance(baseUrl: string, remembered: RememberedJob): Guidance | undefined {
  const text = storedGuidance(baseUrl, remembered, cancelCommand(baseUrl, remembered.id));
  // No path: the retry command must resend this stored text through --estimate alone, not re-read a file that may have changed.
  return text === undefined ? undefined : { text };
}

export function jobInput(input: CommandInput, remembered: RememberedJob | null = null, guidance?: Guidance): JobInput {
  if (input.has("base") && input.flag("base-last-scan")) throw new UsageError("give either --base or --base-last-scan, not both");
  const tokenFlag = input.string("token");
  const token = tokenFlag !== undefined ? (checkedToken(tokenFlag, "--token") ?? "") : checkedToken(process.env.SECSTANT_GITHUB_TOKEN, "SECSTANT_GITHUB_TOKEN");
  if (input.positionals[0] === undefined && remembered) {
    const given = ["ref", "base", "scope", "team"].filter((name) => input.has(name));
    if (given.length > 0 || input.flag("base-last-scan")) {
      throw new UsageError("--estimate alone takes repository, commit, base, scope and team from the estimate, give the repository to set them yourself");
    }
    return {
      repository: remembered.repository,
      ref: remembered.commitSha,
      base: remembered.baseSha ?? undefined,
      scope: remembered.scope,
      team: remembered.teamId ?? undefined,
      token,
      guidance: guidance?.text,
    };
  }
  return {
    repository: input.positional(0, "repository (owner/name or a github.com URL)"),
    ref: input.string("ref"),
    base: input.string("base"),
    baseLastScan: input.flag("base-last-scan"),
    scope: input.list("scope"),
    team: input.string("team"),
    token,
    guidance: guidance?.text,
  };
}

export function paging(input: CommandInput): { limit: number; offset: number } {
  return { limit: input.integer("limit", { min: 1, max: 100 }) ?? 20, offset: input.integer("offset", { min: 0 }) ?? 0 };
}

function eta(seconds: number | null | undefined): string {
  return typeof seconds === "number" ? `about ${formatDuration(seconds * 1000)} left` : "";
}

function jobLabel(job: ResolvedJob): string {
  const base = job.baseSha ? `, changes since ${job.baseSha.slice(0, 12)}` : "";
  const scope = job.scope.length > 0 ? `, scope ${job.scope.join(", ")}` : "";
  return `${repositoryLabel(job.repository)} @ ${job.commitSha.slice(0, 12)}${base}${scope}`;
}

function scanCommand(baseUrl: string, job: ResolvedJob | (RememberedJob & { accountId: string }), estimateId?: string, idempotencyKey?: string, guidanceFile?: string): string {
  const args = ["secstant", "scan", "start"];
  // Guidance stored without its file (an estimate made through MCP) reaches the scan only through --estimate alone.
  const targetFromEstimate = Boolean(job.guidance && !guidanceFile && estimateId);
  if (!targetFromEstimate) {
    args.push(typeof job.repository === "string" ? job.repository : repositoryLabel(job.repository), "--ref", job.commitSha);
    if (job.baseSha) args.push("--base", job.baseSha);
    for (const path of job.scope) args.push(`--scope=${path}`);
    if (guidanceFile) args.push("--guidance-file", guidanceFile);
  }
  const accountId = "account" in job ? job.account.company.id : job.accountId;
  args.push("--account-id", accountId);
  if (job.teamId && !targetFromEstimate) args.push("--team", job.teamId);
  args.push("--pin-team");
  if (estimateId) args.push("--estimate", estimateId);
  if (idempotencyKey) args.push("--idempotency-key", idempotencyKey, "--recover");
  args.push(...serviceArguments(baseUrl));
  return args.map(commandArgument).join(" ");
}

type Details = (readonly [string, string])[];

function shortSha(sha: string | null | undefined): string {
  return sha ? sha.slice(0, 12) : "";
}

function jobDetails(job: { repository: string; commitSha: string | null; baseSha: string | null; scope: readonly string[] | null }): Details {
  return [
    ["Repository", [job.repository, shortSha(job.commitSha)].filter(Boolean).join(" @ ")],
    ...(job.scope ? ([["Scope", job.scope.length > 0 ? job.scope.join(", ") : "whole repository"]] as Details) : []),
    ...(job.baseSha ? ([["Changes", `since ${shortSha(job.baseSha)}`]] as Details) : []),
  ];
}

function resolvedDetails(job: ResolvedJob): Details {
  return jobDetails({ repository: repositoryLabel(job.repository), commitSha: job.commitSha, baseSha: job.baseSha, scope: job.scope });
}

function costDetails(usd: number | null | undefined, credits: number | null | undefined): Details {
  return typeof usd === "number" || typeof credits === "number" ? [["Est. cost", costText(usd, credits)]] : [];
}

function rememberedDetails(remembered: RememberedJob | null): Details {
  if (!remembered) return [];
  return [
    ...jobDetails({
      repository: remembered.repository.replace(/^https:\/\/github\.com\//, ""),
      commitSha: remembered.commitSha,
      baseSha: remembered.baseSha,
      scope: remembered.scope,
    }),
    ...costDetails(remembered.estimatedCostUsd, remembered.estimatedCredits),
  ];
}

type WaitedJob = {
  status: string;
  requote?: { answer_pending?: boolean };
  estimated_completion_seconds?: number;
  repositories?: { name: string; commit_sha: string | null; base_commit_sha?: string | null }[];
};

const FINISH_MS = 700;
const FINISH_HOLD_MS = 350;
const OVERDUE = "taking longer than estimated";

function progress(context: ServiceContext, kind: "estimate" | "scan", id: string, started: number, details: Details = [], totalSeconds?: number) {
  let totalMs: number | null = totalSeconds ? totalSeconds * 1000 : null;
  let delayShown = false;
  let closing: { from: number; clock: number; elapsed: number } | null = null;
  const poll = (job: WaitedJob) => {
    // Only a scan with a queued answer is waited on in this state. The hold is not part
    // of the scan's estimated time, so no progress or time left is shown for it.
    if (job.status === "awaiting_approval") {
      // A line of its own: the status line is cut to the terminal's width.
      if (!delayShown) context.info(ACCEPT_DELAY);
      delayShown = true;
      const label = `${kind} ${shortId(id)}: applying the answer to the revised estimate`;
      const elapsed = () => `${formatDuration(Date.now() - started)} elapsed`;
      context.status.animate(() => `${motionText((Date.now() - started) / 1000)} ${label}  ${elapsed()}`, `${label}, ${elapsed()}`, label);
      return;
    }
    if (totalMs === null && typeof job.estimated_completion_seconds === "number" && job.estimated_completion_seconds > 0) {
      totalMs = Date.now() - started + job.estimated_completion_seconds * 1000;
    }
    const total = totalMs;
    const status = () => (closing ? "completed" : job.status);
    const label = () => `${kind} ${shortId(id)}: ${status()}`;
    const spent = () => closing?.elapsed ?? Date.now() - started;
    const timing = () => {
      const elapsed = spent();
      const left = total === null || closing ? "" : elapsed < total ? `about ${formatDuration(total - elapsed)} left` : OVERDUE;
      return [`${formatDuration(elapsed)} elapsed`, left].filter(Boolean).join(", ");
    };
    const repository = job.repositories?.[0];
    const shown =
      details.length > 0
        ? details
        : repository
          ? jobDetails({ repository: repository.name, commitSha: repository.commit_sha, baseSha: repository.base_commit_sha ?? null, scope: null })
          : [];
    const animated = (): string | string[] => {
      const elapsed = spent();
      const filled = closing ? 1 - (1 - clamp((performance.now() - closing.clock) / FINISH_MS)) ** 3 : 0;
      const ratio = total === null ? null : closing ? closing.from + (1 - closing.from) * filled : Math.min(clamp(elapsed / total), 0.99);
      const percent = ratio === null ? "" : `${Math.floor(ratio * 100)}%`;
      const motion = motionText((Date.now() - started) / 1000);
      if (ratio !== null && total !== null) {
        const panel: PanelLine[] = [
          { text: "secstant", style: "bold" },
          { text: kind === "estimate" ? "Estimating the cost of a scan" : "Scanning for security vulnerabilities", style: "dim" },
          "",
          [kind === "estimate" ? "Estimate" : "Scan", shortId(id)],
          ...shown,
          ["Status", status(), motion],
          ["Progress", percent],
          ["Elapsed", formatDuration(elapsed)],
          ["Remaining", closing ? formatDuration(0) : elapsed < total ? `about ${formatDuration(total - elapsed)}` : OVERDUE],
        ];
        const view = progressView(ratio, panel, context.status.size());
        if (view) return view;
      }
      return `${motion} ${label()}  ${ratio === null ? "" : `${progressBar(ratio)} ${percent}  `}${styled(timing(), "dim")}`;
    };
    context.status.animate(animated, `${label()}, ${timing()}`, label());
  };
  const finish = async (): Promise<void> => {
    if (totalMs === null || !context.status.live) return;
    const elapsed = Date.now() - started;
    closing = { from: Math.min(clamp(elapsed / totalMs), 0.99), clock: performance.now(), elapsed };
    await new Promise((resolve) => setTimeout(resolve, FINISH_MS + FINISH_HOLD_MS));
  };
  return { poll, finish };
}

function outage(context: ServiceContext, kind: "estimate" | "scan", id: string) {
  return (error: unknown) =>
    context.warn(
      `reading ${kind} ${shortId(id)} failed (${errorText(error)}). The ${kind} keeps running, retrying for up to ${formatDuration(WAIT_OUTAGE_LIMIT_MS)}`,
    );
}

function commandArgument(value: string): string {
  if (/^[a-z0-9_./:=-]+$/i.test(value)) return value;
  return `'${value.replaceAll("'", "'\\''")}'`;
}

async function withInterruptHint<T>(context: ServiceContext, message: string, command: string, run: () => Promise<T>): Promise<T> {
  function interrupted(): never {
    context.status.clear();
    writeSync(2, `${message} Continue with:\n${command}\n`);
    process.exit(130);
  }
  process.once("SIGINT", interrupted);
  try {
    return await run();
  } finally {
    process.off("SIGINT", interrupted);
  }
}

function jobReadCommand(baseUrl: string, action: "scan show" | "estimate show" | "scan findings" | "scan accept" | "scan decline", ...args: string[]): string {
  return [`secstant ${action}`, ...[...args, ...serviceArguments(baseUrl)].map(commandArgument)].join(" ");
}

function interruptibleWait<T>(context: ServiceContext, baseUrl: string, kind: "scan" | "estimate", id: string, read: () => Promise<T>): Promise<T> {
  const command = jobReadCommand(baseUrl, `${kind} show`, id, "--wait");
  return withInterruptHint(context, `Stopped waiting locally. The service continues the ${kind}.`, command, read);
}

function resolveShowId(context: ServiceContext, service: ServiceClient, kind: "scan" | "estimate", reference: string, wait: boolean): Promise<string> {
  const resolveId = kind === "scan" ? resolveScanId : resolveEstimateId;
  const read = () => resolveId(service, reference);
  if (!wait) return read();
  return withInterruptHint(context, `Stopped looking up the ${kind} ID.`, jobReadCommand(service.baseUrl, `${kind} show`, reference, "--wait"), read);
}

function beganAt(at: number | null | undefined): number | null {
  return typeof at === "number" && Number.isFinite(at) ? Math.min(at, Date.now()) : null;
}

async function settledEstimate(context: ServiceContext, service: ServiceClient, id: string, wait: boolean, details?: Details): Promise<Estimate> {
  if (!wait) return service.getEstimate(id);
  const remembered = recallEstimate(service.baseUrl, id);
  const { estimate, view } = await interruptibleWait(context, service.baseUrl, "estimate", id, async () => {
    const view = progress(context, "estimate", id, beganAt(remembered?.createdAt) ?? Date.now(), details ?? rememberedDetails(remembered));
    const estimate = await waitForEstimate(service, id, { onPoll: view.poll, onOutage: outage(context, "estimate", id) });
    return { estimate, view };
  });
  if (estimate.status === "completed") await view.finish();
  return estimate;
}

async function settledScan(context: ServiceContext, id: string, wait: boolean, details?: Details, totalSeconds?: number): Promise<Scan> {
  const service = await context.service();
  if (!wait) return service.getScan(id);
  const remembered = recallScan(service.baseUrl, id);
  const { scan, view } = await interruptibleWait(context, service.baseUrl, "scan", id, async () => {
    const began = beganAt(remembered?.createdAt) ?? beganAt(serverTimestamp(await scanCreatedDate(service, id))) ?? Date.now();
    const view = progress(context, "scan", id, began, details ?? rememberedDetails(remembered), totalSeconds);
    const scan = await waitForScan(service, id, { onPoll: view.poll, onOutage: outage(context, "scan", id) });
    return { scan, view };
  });
  if (scan.status === "completed") await view.finish();
  return scan;
}

async function preflight(service: ServiceClient, accountId: string, options: { estimateId?: string; idempotencyKey?: string } = {}): Promise<void> {
  if (options.idempotencyKey && knownIdempotencyKey(service.baseUrl, options.idempotencyKey)) return;
  const pending = await findPendingEstimate(service, options.estimateId);
  if (!pending) return;
  const quote = pending.remembered;
  const cancel = cancelCommand(service.baseUrl, quote.id);
  storedGuidance(service.baseUrl, quote, cancel);
  const start = scanCommand(service.baseUrl, { ...quote, accountId: quote.scanAttempt?.accountId ?? quote.accountId ?? accountId }, quote.id, quote.scanAttempt?.key, quote.guidanceFile);
  throw new ToolError("pending_estimate", `estimate ${pending.reference} is pending, start its scan: ${start}, or cancel it: ${cancel}`, null, {
    estimate_id: pending.remembered.id,
    estimate_status: pending.status,
    scan_command: start,
    cancel_command: cancel,
  });
}

function estimateText(estimate: Estimate, listed: LatestEstimate | null = null): string {
  return renderKeyValues([
    ["estimate", estimate.id],
    ...(listed?.description ? ([["for", listed.description]] as const) : []),
    ...(listed?.created_date ? ([["created", formatTimestamp(listed.created_date)]] as const) : []),
    ["status", estimate.status],
    ...(estimate.status === "completed"
      ? ([
          ["cost", costText(estimate.estimated_cost_usd, estimate.estimated_credits)],
          ["scan time", typeof estimate.estimated_scan_seconds === "number" ? `about ${formatDuration(estimate.estimated_scan_seconds * 1000)}` : null],
        ] as const)
      : []),
    ...(estimate.status === "processing" ? ([["remaining", eta(estimate.estimated_completion_seconds)]] as const) : []),
    ...(estimate.error ? ([["error", jobFailureText(estimate.error)]] as const) : []),
  ]);
}

const estimateCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["estimate", "create"],
    summary: "Estimate the cost of scanning a GitHub repository",
    usage: "<repository>",
    details: [
      "Prices the scan from the sizes of the repository's source files, in about a minute.",
      "--deep-estimate builds the repository on the service: more exact, about 20 minutes or more. A scan with --base or --base-last-scan always gets a deep estimate.",
      "Prints the `scan start` command for this estimate.",
      "--guidance-file is not sent with the estimate and does not change its cost. The printed command sends it with the scan.",
      "The estimate is pending until a scan uses it or `estimate cancel` clears it. No other estimate or scan starts while one is pending.",
      "<repository> is owner/name or a github.com URL.",
    ].join("\n"),
    options: JOB_OPTIONS,
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const guidance = readGuidanceFile(input);
      await requireMinimumVersion(cliVersion());
      const client = await context.service();
      const { job, service } = await context.busy("Preparing the estimate", async () => {
        const prepared = await prepareJob(client, jobInput(input, null, guidance));
        await preflight(prepared.service, prepared.job.account.company.id);
        return prepared;
      });
      const accepted = await context.busy("Submitting the estimate", () => submitEstimate(service, job, { deep: input.flag("deep-estimate") }));
      rememberEstimate(service.baseUrl, accepted.id, job, guidance?.path);
      const seconds = accepted.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS;
      const next = scanCommand(service.baseUrl, job, accepted.id, undefined, guidance?.path);
      if (!input.flag("wait")) {
        context.output(
          {
            estimate_id: accepted.id,
            status: "processing",
            repository: job.repository.url,
            commit_sha: job.commitSha,
            base_commit_sha: job.baseSha,
            scope: job.scope,
            team_id: job.teamId,
            estimated_completion_seconds: seconds,
            scan_command: next,
          },
          () =>
            [
              `Estimate ${shortId(accepted.id)} started for ${jobLabel(job)} (${eta(seconds)}).`,
              `Monitor it with:  ${jobReadCommand(service.baseUrl, "estimate show", accepted.id, "--wait")}`,
              `Start the scan:  ${next}`,
            ].join("\n"),
        );
        return;
      }
      context.info(`Estimate ${shortId(accepted.id)} started for ${jobLabel(job)} (${eta(seconds)}).`);
      const estimate = withFailureAction(await settledEstimate(context, service, accepted.id, true, resolvedDetails(job)), [`${job.repository.owner}/${job.repository.name}`]);
      context.output({ ...estimate, scan_command: estimate.status === "completed" ? next : null }, () =>
        [estimateText(estimate), ...(estimate.status === "completed" ? ["", `Start the scan:  ${next}`] : [])].join("\n"),
      );
      return estimate.status === "completed" ? 0 : 1;
    },
  },
  {
    path: ["estimate", "show"],
    summary: "Show an estimate: status and estimated cost",
    usage: "[estimate-id]",
    details: "Without an id, shows the most recent estimate. The start of an id is enough.",
    options: { wait: JOB_OPTIONS.wait },
    positionals: { min: 0, max: 1 },
    async run(context, input) {
      const service = await context.service();
      let latest: LatestEstimate | null = null;
      if (input.positionals[0] === undefined) {
        const lookup = () => service.latestEstimate();
        latest = input.flag("wait")
          ? await withInterruptHint(context, "Stopped before identifying an estimate. This command looks up the latest estimate again.", jobReadCommand(service.baseUrl, "estimate show", "--wait"), lookup)
          : await lookup();
      }
      const id = input.positionals[0] === undefined ? latest?.id : await resolveShowId(context, service, "estimate", input.positionals[0], input.flag("wait"));
      if (!id) {
        context.output({ estimate: null }, () => "The account has no estimates. Create one with: secstant estimate create <owner/repo>");
        return 0;
      }
      const remembered = recallEstimate(service.baseUrl, id);
      // Upgrade old entries only when the account and the quote can be read under the same identity.
      const owner = remembered && !remembered.accountId ? await service.bindAccount().catch(() => null) : null;
      const estimate = withFailureAction(await settledEstimate(context, owner?.client ?? service, id, input.flag("wait")), [remembered?.repository]);
      let next: string | null = null;
      // A cancelled estimate whose guidance was cleared gets no command: it would silently start the scan without it.
      if (estimate.status === "completed" && remembered && !(remembered.state === "cancelled" && remembered.guidanceCleared)) {
        const accountId = remembered.accountId ?? owner?.account.company.id;
        if (accountId?.trim()) next = scanCommand(service.baseUrl, { ...remembered, accountId }, id, remembered.scanAttempt?.key, remembered.guidanceFile);
      }
      context.output({ ...estimate, description: latest?.description ?? null, created_date: latest?.created_date ?? null, scan_command: next }, () =>
        [
          estimateText(estimate, latest),
          ...(next ? ["", `Start the scan:  ${next}`] : []),
        ].join("\n"),
      );
      return estimate.status === "failed" ? 1 : 0;
    },
  },
  {
    path: ["estimate", "cancel"],
    summary: "Clear the pending estimate on this computer",
    usage: "[estimate-id]",
    details: [
      "Without an id, cancels the pending estimate. The start of an id is enough.",
      "The service keeps the estimate.",
    ].join("\n"),
    positionals: { min: 0, max: 1 },
    async run(context, input) {
      const service = await context.service();
      const result = cancelPendingEstimate(service.baseUrl, input.positionals[0]);
      context.output({ estimate_id: result.id, cancelled: result.cancelled }, () => {
        if (result.id === null) return "No pending estimate on this computer.";
        return result.cancelled ? `Cancelled estimate ${shortId(result.id)} on this computer.` : `Estimate ${shortId(result.id)} is not pending.`;
      });
    },
  },
];

// What a scan paused for a decision on its revised estimate needs from the user.
function heldLines(scan: Scan, view: RequoteView, baseUrl: string): string[] {
  const lines = ["", "The scan is paused because its expected cost exceeds the original estimate."];
  if (view.answer_pending) {
    return [...lines, `An answer is queued and the service has not applied it yet. ${ACCEPT_DELAY} Follow it with: ${jobReadCommand(baseUrl, "scan show", scan.id, "--wait")}`];
  }
  if (view.notice) lines.push(view.notice);
  const refusal = acceptRefusal(view);
  if (refusal) lines.push(refusal);
  if (view.can_answer === false) return [...lines, CANNOT_ANSWER];
  if (!refusal) lines.push(`Accept and resume at the revised price:  ${jobReadCommand(baseUrl, "scan accept", scan.id)}`);
  lines.push(`Decline and stop the scan without a charge:  ${jobReadCommand(baseUrl, "scan decline", scan.id)}`);
  return lines;
}

function scanText(scan: Scan, severities: readonly string[], baseUrl: string, presented: RequoteView | null = null): string {
  const done = scanSettled(scan) && scan.status === "completed";
  const held = scan.status === "awaiting_approval" ? (presented ?? presentRequote(scan.requote ?? {}, null)) : null;
  const decided = !held && scan.requote ? requoteOutcomeText(scan.requote) : null;
  const lines = [
    renderKeyValues([
      ["scan", scan.id],
      ["status", scan.status === "completed" && !done ? "processing" : scan.status],
      ["repository", repositoriesText(scan) || undefined],
      ...(done ? ([["cost", costText(scan.cost_usd, scan.credits)]] as const) : []),
      ...(held
        ? ([
            ["original estimate", amountText(held.original, held.unit)],
            ["revised estimate", amountText(held.revised, held.unit)],
          ] as const)
        : []),
      ...(decided ? ([["revised estimate", decided]] as const) : []),
      ...(!scanSettled(scan) && !held ? ([["remaining", eta(scan.estimated_completion_seconds)]] as const) : []),
      ...(typeof scan.notes === "string" && scan.notes ? ([["notes", scan.notes]] as const) : []),
      ...(scan.error ? ([["error", jobFailureText(scan.error)]] as const) : []),
    ]),
  ];
  if (held) lines.push(...heldLines(scan, held, baseUrl));
  if (done) {
    const all = numberedFindings(scan);
    const selected = selectFindings(all, severities);
    const counts = countsText(severityCounts(all));
    lines.push(
      "",
      `${all.length} finding${all.length === 1 ? "" : "s"}${counts ? `: ${counts}` : ""}${selected.length !== all.length ? ` (${selected.length} shown)` : ""}`,
      renderTable(selected, [
        { header: "#", value: (row) => row.number },
        { header: "severity", value: (row) => row.finding.severity },
        { header: "confidence", value: (row) => row.finding.confidence },
        { header: "title", value: (row) => row.finding.title, maxWidth: 80 },
        { header: "file", value: (row) => findingFiles(row.finding)[0], maxWidth: 50 },
      ]),
    );
    if (all.length > 0) {
      lines.push("");
      if (selected.length > 0) lines.push(`One finding in full: ${jobReadCommand(baseUrl, "scan show", scan.id, "--finding", String(selected[0].number))}`);
      lines.push(`All findings: ${jobReadCommand(baseUrl, "scan findings", scan.id)}`);
      lines.push(`Save them to a file: ${jobReadCommand(baseUrl, "scan findings", scan.id, "--out", "findings.md")}`);
    }
  }
  return lines.join("\n");
}

async function requiredEstimate(context: ServiceContext, service: ServiceClient, estimateId: string, resume: string, details: Details): Promise<Estimate> {
  const estimate = withFailureAction(await settledEstimate(context, service, estimateId, true, details), [details.find(([label]) => label === "Repository")?.[1].split(" @ ")[0]]);
  if (estimate.status !== "completed") {
    throw new ToolError(
      estimate.error?.code ?? "estimation_failed",
      `required estimate ${shortId(estimateId)} failed, no scan was started: ${estimate.error ? jobFailureSentence(estimate.error) : "no reason was given"}`,
    );
  }
  context.info(
    [
      `Estimate ${shortId(estimateId)} completed: ${costText(estimate.estimated_cost_usd, estimate.estimated_credits)}`,
      typeof estimate.estimated_scan_seconds === "number" ? `, scan time about ${formatDuration(estimate.estimated_scan_seconds * 1000)}` : "",
      `.\nIf the next step is interrupted, continue with:  ${resume}`,
    ].join(""),
  );
  return estimate;
}

function decisionHint(baseUrl: string, id: string): string {
  return `see its revised estimate with: ${jobReadCommand(baseUrl, "scan show", id)}`;
}

// The exit code when the service did not confirm the answer. Only a declined scan that did
// stop for it is a success: any other scan may be running, and charged, on someone else's answer.
function unconfirmedExit(answer: RequoteAnswer, scan: Scan): number {
  if (scanHeld(scan)) return EXIT_NEEDS_DECISION;
  return answer === "decline" && scan.status === "failed" && scan.error?.code === "estimate_not_accepted" ? 0 : EXIT_FAILED;
}

function answerCommand(answer: RequoteAnswer): CommandSpec<ServiceContext> {
  const accept = answer === "accept";
  return {
    path: ["scan", answer],
    summary: accept ? "Accept the revised estimate of a paused scan" : "Decline the revised estimate of a paused scan",
    usage: "<scan-id>",
    details: [
      accept
        ? "The scan resumes and is charged up to the revised estimate. Asks for no confirmation."
        : "The scan stops without a charge. Asks for no confirmation.",
      ...(accept
        ? [
            "Sends nothing when the estimate cannot be accepted: it is not below the scan cost limit, or the account's credits do not cover it.",
            `${ACCEPT_DELAY} --wait follows the scan until it ends.`,
            "With --wait, a scan that an operator continued at its original price and that completed exits 0, with the answer not_applied.",
          ]
        : []),
      "The service applies the answer after it is queued. `scan show` reports what became of it.",
      "Exit code: 4 when the command ends with the scan still paused for a decision, 1 when the scan is not waiting for one or the answer could not be confirmed.",
    ].join("\n"),
    options: accept ? { wait: JOB_OPTIONS.wait } : {},
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const client = await context.service();
      // An accept is charged: the account read, the scan read and the answer go out under one account.
      // A decline needs no account read, which fails when the billing service is down.
      const bound = accept ? await client.bindAccount() : null;
      const service = bound?.client ?? client;
      const id = await resolveScanId(service, input.positional(0, "scan id"));
      const scan = withFailureAction(await service.getScan(id));
      const show = jobReadCommand(service.baseUrl, "scan show", id);
      if (scan.status !== "awaiting_approval") {
        throw new ToolError("not_awaiting_approval", `scan ${shortId(id)} is not waiting for a decision on a revised estimate (status ${scan.status}), see it with: ${show}`, null, { scan_id: id });
      }
      if (!scanHeld(scan)) {
        throw new ToolError("answer_queued", `an answer to the revised estimate of scan ${shortId(id)} is already queued, follow it with: ${show} --wait`, null, { scan_id: id });
      }
      const report = (result: string, current: Scan, view: RequoteView | null, lines: string[], reason?: string) =>
        context.output({ answer: result, ...(reason ? { reason } : {}), ...scanView(current, view) }, () =>
          [...lines, "", scanText(current, [], service.baseUrl, view)].join("\n"),
        );
      if (bound) {
        const presented = await presentHeld(service, scan, bound.account.company);
        const refusal = acceptRefusal(presented);
        if (refusal) {
          report("not_sent", scan, presented, ["No answer was sent: the revised estimate cannot be accepted now."], refusal);
          return EXIT_NEEDS_DECISION;
        }
        context.info(
          `Accepting the revised estimate of ${amountText(presented.revised, presented.unit)} for scan ${shortId(id)} (original estimate ${amountText(presented.original, presented.unit)}).`,
        );
      }
      const sent = await withInterruptHint(context, "The answer may have been sent. Check the scan before answering again.", show, () =>
        sendRequoteAnswer(service, id, answer),
      );
      if (sent.outcome === "queued") {
        if (accept && input.flag("wait")) {
          context.info(`Answer queued for scan ${shortId(id)}.`);
          const ended = withFailureAction(await settledScan(context, id, true));
          const view = await heldRequote(service, ended);
          const dropped = scanHeld(ended);
          const result = acceptResult(ended);
          const note = dropped
            ? "The answer was not applied. The scan is paused for a decision again."
            : result === "not_applied"
              ? "The answer was not applied."
              : result === "unconfirmed"
                ? "The service does not say whether the answer was applied."
                : null;
          context.output({ answer: result, ...scanView(ended, view) }, () =>
            [...(note ? [note, ""] : []), scanText(ended, [], service.baseUrl, view)].join("\n"),
          );
          if (dropped) return EXIT_NEEDS_DECISION;
          return ended.status === "completed" && result !== "unconfirmed" ? 0 : EXIT_FAILED;
        }
        context.output({ answer: "queued", ...scanView(sent.scan) }, () =>
          [
            accept
              ? `Answer queued for scan ${shortId(id)}. The scan resumes at the revised price once the service applies it. ${ACCEPT_DELAY}`
              : `Answer queued for scan ${shortId(id)}. The scan stops without a charge once the service applies it.`,
            accept ? `Follow it with: ${show} --wait` : `Check it with: ${show}`,
          ].join("\n"),
        );
        return 0;
      }
      const current = withFailureAction(sent.scan);
      const view = await heldRequote(service, current);
      if (sent.outcome === "refused") {
        report("not_sent", current, view, [`The service did not take the answer. ${sent.reason}`], sent.reason);
        return unconfirmedExit(answer, current);
      }
      const state = scanHeld(current)
        ? "No answer is queued: it was not recorded, or the service dropped it. It is safe to run the command again."
        : current.status === "awaiting_approval"
          ? "An answer is queued. It could not be confirmed as this one."
          : "The scan is no longer waiting for a decision.";
      report("unconfirmed", current, view, [`The answer is not confirmed: ${sent.reason}.`, state], sent.reason);
      return unconfirmedExit(answer, current);
    },
  };
}

const scanCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["scan", "start"],
    summary: "Scan a GitHub repository",
    usage: "[repository]",
    details: [
      "Charged to the account's credits. Asks for no confirmation.",
      "With --estimate alone, the scan uses the repository, commit, base, scope, team and guidance of that estimate. --guidance-file replaces the guidance.",
      "An estimate must have completed before its scan starts.",
      "While an estimate created on this computer is pending, only its own scan starts. `estimate cancel` clears it.",
      "Without --estimate, an estimate is created first when the service requires one. The command prints its cost, then submits the scan.",
      "If the outcome is unknown after sending, run the complete printed recovery command with the original account and key.",
      "A scan whose expected cost exceeds its estimate is paused until `scan accept` or `scan decline` answers the revised estimate. --wait ends there.",
      NEEDS_DECISION_HINT,
      "<repository> is owner/name or a github.com URL.",
    ].join("\n"),
    options: {
      ...JOB_OPTIONS,
      estimate: { type: "string", description: "Estimate to scan against (id, or the start of it)", valueName: "id" },
      "account-id": { type: "string", description: "Require the account that prepared this scan", valueName: "id" },
      "pin-team": { type: "boolean", description: "Require the exact --team ID, or no team if omitted" },
      recover: { type: "boolean", description: "Resubmit the original scan request using its account ID and idempotency key" },
      "idempotency-key": { type: "string", description: "Key of an earlier attempt, to get its scan instead of starting a new one", valueName: "uuid" },
    },
    positionals: { min: 0, max: 1 },
    async run(context, input) {
      const fromFile = readGuidanceFile(input);
      await requireMinimumVersion(cliVersion());
      const recover = input.flag("recover");
      const expectedAccountId = input.string("account-id");
      const given = validateIdempotencyKey(input.string("idempotency-key"), recover, expectedAccountId);
      const client = await context.service();
      const reference = input.string("estimate");
      const remembered = reference ? recallEstimate(client.baseUrl, reference) : null;
      if (input.positionals[0] === undefined && !remembered) {
        throw new UsageError(
          reference
            ? `no estimate ${reference} was created on this computer, give the repository and the options the estimate was created with`
            : "give the repository (owner/name or a github.com URL), or --estimate with an estimate created on this computer",
        );
      }
      const useRememberedTarget = input.positionals[0] === undefined;
      if (useRememberedTarget && remembered?.state === "cancelled" && remembered.guidanceCleared && !input.has("guidance-file")) {
        throw invalid(`estimate ${shortId(remembered.id)} was cancelled on this computer and its stored guidance was cleared, give --guidance-file <path> to send guidance, or an empty file to send none`);
      }
      // A given file always wins, even a blank one: it means no guidance, not the estimate's.
      const guidance = input.has("guidance-file") ? fromFile : useRememberedTarget && remembered ? rememberedGuidance(client.baseUrl, remembered) : undefined;
      if (remembered?.accountId && expectedAccountId !== undefined && remembered.accountId !== expectedAccountId) {
        throw new ToolError("account_mismatch", "The specified account differs from the account that created this estimate.");
      }
      const { job, service } = await context.busy("Preparing the scan", async () => {
        const prepared = await prepareJob(client, {
          ...jobInput(input, remembered, guidance),
          expectedAccountId: remembered?.accountId ?? expectedAccountId,
          recover,
          pinTeam: input.flag("pin-team") || (useRememberedTarget && remembered !== null),
        });
        await preflight(prepared.service, prepared.job.account.company.id, { estimateId: remembered?.id ?? reference, idempotencyKey: given });
        return prepared;
      });
      context.info(`Account: ${job.account.company.name}`);
      const idempotencyKey = given ?? (remembered?.state === "pending" ? remembered.scanAttempt?.key : undefined) ?? newIdempotencyKey();
      let estimateId = remembered?.id ?? reference;
      let estimate: Estimate | null = null;
      if (estimateId) {
        const id = estimateId;
        const submitted = knownIdempotencyKey(service.baseUrl, idempotencyKey);
        const read = await context.busy("Checking the estimate", () => estimateForScan(service, id, { submitted, recover }));
        if (read.unfinished) {
          throw new ToolError(
            "estimate_pending",
            `estimate ${shortId(id)} has not completed, nothing was submitted or charged, wait for it with: ${jobReadCommand(service.baseUrl, "estimate show", id, "--wait")}`,
          );
        }
        estimate = read.estimate;
      }

      if (!estimateId && !recover) {
        const requirement = estimateRequirement(job.account, job.baseSha !== null);
        if (requirement.required) {
          const reason = estimateReasonText(requirement);
          const created = await context.busy("Submitting the estimate", () => submitEstimate(service, job, { deep: input.flag("deep-estimate") }));
          rememberEstimate(service.baseUrl, created.id, job, guidance?.path);
          estimateId = created.id;
          context.info(
            [
              `An estimate is required before this scan (${reason}).`,
              `Estimate ${shortId(created.id)} started for ${jobLabel(job)} (${eta(created.estimated_completion_seconds ?? ESTIMATE_TYPICAL_SECONDS)}).`,
              "The scan is submitted when the estimate completes.",
            ].join("\n"),
          );
          estimate = await requiredEstimate(context, service, created.id, scanCommand(service.baseUrl, job, created.id, idempotencyKey, guidance?.path), resolvedDetails(job));
        }
      }

      context.info(`Idempotency key: ${idempotencyKey}`);
      const retry = scanCommand(service.baseUrl, job, estimateId, idempotencyKey, guidance?.path);
      const recovery = "Use the same account" + (job.token ? " and the same GitHub token in SECSTANT_GITHUB_TOKEN." : ".");
      const accepted = await withInterruptHint(context, `The scan may have been accepted. ${recovery}`, retry, () =>
        context.busy("Submitting the scan", () => submitScan(service, job, estimateId, idempotencyKey, `${recovery} Retry with: ${retry}`)),
      );
      context.info(`Scan ID: ${accepted.id}`);
      if (estimateId) markEstimateUsed(service.baseUrl, estimateId, accepted.id);
      const replayed = accepted.replayed === true;
      rememberScan(service.baseUrl, accepted.id, job, { usd: estimate?.estimated_cost_usd, credits: estimate?.estimated_credits, replayed });
      const seconds = scanSeconds(accepted, estimate);
      const started = replayed
        ? `Scan ${shortId(accepted.id)} already exists for this idempotency key. No new scan was started.`
        : `Scan ${shortId(accepted.id)} started for ${jobLabel(job)} (${eta(seconds)}).`;

      if (!input.flag("wait")) {
        const current = replayed ? await service.getScan(accepted.id).catch(() => null) : null;
        const status = replayed ? current?.status ?? null : "pending";
        const ended = current !== null && scanSettled(current);
        const paused = current !== null && scanHeld(current);
        const follow = jobReadCommand(service.baseUrl, "scan show", accepted.id, ...(ended || paused ? [] : ["--wait"]));
        const hint = ended
          ? `View the result with: ${follow}`
          : paused
            ? `It is paused for a decision on a revised estimate. See it with: ${follow}`
            : `Monitor it with: ${follow}`;
        const displayStatus = status === "completed" && !ended ? "processing (waiting for findings)" : status ?? "unavailable";
        context.output(
          {
            scan_id: accepted.id,
            status,
            replayed,
            idempotency_key: idempotencyKey,
            estimate_id: estimateId ?? null,
            estimated_cost_usd: estimate?.estimated_cost_usd ?? null,
            estimated_credits: estimate?.estimated_credits ?? null,
            account: job.account.company.name,
            repository: job.repository.url,
            commit_sha: job.commitSha,
            base_commit_sha: job.baseSha,
            scope: job.scope,
            team_id: accepted.team_id === undefined ? job.teamId : accepted.team_id,
            estimated_completion_seconds: replayed ? (current?.status === "awaiting_approval" ? null : current?.estimated_completion_seconds ?? null) : seconds,
          },
          () => [started, ...(replayed ? [`Current status: ${displayStatus}`] : []), hint].join("\n"),
        );
        return;
      }
      context.info(started);
      const waited = settledScan(
        context,
        accepted.id,
        true,
        [...resolvedDetails(job), ...costDetails(estimate?.estimated_cost_usd, estimate?.estimated_credits)],
        replayed ? undefined : seconds,
      );
      const scan = withFailureAction(
        await waited.catch((error) => {
          throw annotated(
            error,
            `the scan is still running, follow it with: ${jobReadCommand(service.baseUrl, "scan show", accepted.id, "--wait")}`,
            { scan_id: accepted.id },
          );
        }),
      );
      // The account read before the scan predates its hold, so the balance is read again.
      const presented = await heldRequote(service, scan);
      context.output({ ...scanView(scan, presented), replayed, idempotency_key: idempotencyKey, estimate_id: estimateId ?? null }, () =>
        scanText(scan, [], service.baseUrl, presented),
      );
      return scan.status === "completed" ? 0 : scanHeld(scan) ? EXIT_NEEDS_DECISION : 1;
    },
  },
  {
    path: ["scan", "list"],
    summary: "List the account's scans",
    options: {
      status: { type: "string", description: `Only scans with this status (${SCAN_STATUSES.join(", ")})`, valueName: "status" },
      ...PAGING_OPTIONS,
    },
    positionals: { max: 0 },
    async run(context, input) {
      const status = input.string("status");
      if (status !== undefined && !SCAN_STATUSES.includes(status)) throw new UsageError(`--status must be one of ${SCAN_STATUSES.join(", ")}`);
      const service = await context.service();
      const list = await service.listScans({ status, ...paging(input) });
      context.output(scanListView(list), () =>
        renderTable(list.scans, [
          { header: "scan", value: (scan) => shortId(scan.id) },
          { header: "status", value: (scan) => scan.status },
          { header: "created", value: (scan) => formatTimestamp(scan.created_date) },
          { header: "cost", value: (scan) => (scan.completed ? costText(scan.cost_usd, scan.credits) : null) },
          { header: "repository", value: (scan) => scan.repositories?.[0]?.name || scan.description, maxWidth: 50 },
          { header: "commit", value: (scan) => scan.repositories?.[0]?.commit_sha?.slice(0, 12) },
        ]),
      );
    },
  },
  {
    path: ["scan", "show"],
    summary: "Show a scan: status, cost and findings",
    usage: "<scan-id>",
    details: [
      "Findings are numbered by severity, then confidence. `secstant scan findings` uses the same numbers.",
      "A scan paused for a decision shows its original and revised estimate and the commands that answer it. --wait ends there.",
      "Exit code: 1 when the scan failed, 4 when --wait ends on a scan paused for a decision.",
    ].join("\n"),
    options: {
      wait: JOB_OPTIONS.wait,
      severity: SEVERITY_OPTION,
      finding: { type: "string", description: "Print one finding in full, by its number in the list", valueName: "n" },
    },
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const service = await context.service();
      const id = await resolveShowId(context, service, "scan", input.positional(0, "scan id"), input.flag("wait"));
      const scan = withFailureAction(await settledScan(context, id, input.flag("wait")));
      const number = input.integer("finding", { min: 1 });
      if (number !== undefined) {
        const completed = completedScan(scan, jobReadCommand(service.baseUrl, "scan show", id, "--wait"), decisionHint(service.baseUrl, id));
        const found = findingByNumber(id, numberedFindings(completed), number);
        context.output({ scan_id: scan.id, number: found.number, ...found.finding }, () => findingText(found));
        return 0;
      }
      const presented = await heldRequote(service, scan);
      context.output(scanView(scan, presented), () => scanText(scan, input.list("severity"), service.baseUrl, presented));
      if (scan.status === "failed") return 1;
      return input.flag("wait") && scanHeld(scan) ? EXIT_NEEDS_DECISION : 0;
    },
  },
  answerCommand("accept"),
  answerCommand("decline"),
  {
    path: ["scan", "findings"],
    summary: "Print the findings of a completed scan, or save them with --out <file>",
    usage: "<scan-id>",
    details:
      "Writes every finding in full as Markdown, or as JSON with --json.",
    options: {
      out: { type: "string", description: "Write to this file instead of standard output", valueName: "file" },
      severity: SEVERITY_OPTION,
    },
    positionals: { min: 1, max: 1 },
    async run(context, input) {
      const format = context.json ? "json" : "md";
      const service = await context.service();
      const id = await resolveScanId(service, input.positional(0, "scan id"));
      const scan = completedScan(await service.getScan(id), jobReadCommand(service.baseUrl, "scan show", id, "--wait"), decisionHint(service.baseUrl, id));
      const severities = input.list("severity");
      const text = findingsFileText(scan, format, severities);
      const out = input.string("out");
      if (!out) {
        context.print(text);
        return;
      }
      const path = resolve(out);
      writeFileSync(path, printable(text));
      const count = selectFindings(numberedFindings(scan), severities).length;
      context.output({ scan_id: scan.id, format, findings: count, file: path }, () => `Wrote ${count} finding${count === 1 ? "" : "s"} of ${shortId(scan.id)} to ${path}`);
    },
  },
];

const CLIENT_OPTIONS = {
  client: {
    type: "string",
    multiple: true,
    description: `MCP clients to change: ${CLIENT_IDS.join(", ")} (repeatable or comma-separated)`,
    valueName: "name",
  },
  all: { type: "boolean", description: "Change every MCP client" },
} as const;

export const mcpCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["mcp"],
    summary: "Serve the Secstant tools to an MCP host over stdio",
    details: [
      "Runs an MCP server on stdin/stdout. Without a stored sign-in, the first tool call opens the sign-in page.",
      "",
      "To add it to an MCP client, run: secstant mcp install",
    ].join("\n"),
    positionals: { max: 0 },
    async run(_context, input) {
      const session = new ServiceSession(input);
      return serve({
        name: "secstant",
        version: cliVersion(),
        instructions: SERVICE_MCP_INSTRUCTIONS,
        register: (server) => registerServiceTools(server, session),
        initialized: () =>
          void session.refreshPocAccess().catch((error) => {
            if (session.pocGate.open) process.stderr.write(`secstant mcp: could not check the PoC access of the stored sign-in (${errorText(error)}), the PoC tools keep their stored visibility\n`);
          }),
      });
    },
  },
  {
    path: ["mcp", "install"],
    summary: "Add Secstant to Claude Code, Codex, VS Code or Antigravity",
    details: [
      "In a terminal, asks which clients to add Secstant to, with the detected ones marked. --client or --all skips the question.",
      "Without a terminal and without --client or --all, adds Secstant to Claude Code and prints the setup of the other clients.",
      "Keeps an existing secstant entry in each client. A matching setup can be installed again safely.",
    ].join("\n"),
    options: CLIENT_OPTIONS,
    positionals: { max: 0 },
    async run(context, input) {
      const launch = mcpLaunch();
      const setup = { ...launch, commands: clientCommands(launch), configuration: mcpConfiguration(launch) };
      const clients = await chosenClients(context, input, "Add Secstant to which MCP clients?");
      if (clients === "interrupted") return 130;
      if (clients === null) {
        const result = addToClaudeCode(launch);
        context.output({ claude_code: result.outcome, ...setup }, () => installText([result], launch));
        return 0;
      }
      if (!clients.length) return nothingChosen(context);
      const results = installClients(clients, launch);
      return reportResults(context, results, setup, () => installText(results, launch));
    },
  },
];

/** The clients named by the flags or picked in a terminal, or null when there is neither. */
async function chosenClients(context: ServiceContext, input: CommandInput, question: string): Promise<ClientId[] | "interrupted" | null> {
  const named = clientSelection(input);
  if (named || context.json || !process.stdin.isTTY || !process.stderr.isTTY) return named;
  context.status.clear();
  return pickClients(question, detectClients(), { input: process.stdin, output: process.stderr });
}

function nothingChosen(context: ServiceContext): number {
  context.output({ clients: [] }, () => "No clients chosen. Nothing was changed.");
  return 0;
}

type ClientResult = InstallResult | RemovalResult;

function claudeCodeOutcome(results: readonly ClientResult[]): string | null {
  return results.find((result) => result.client === "claude-code")?.outcome ?? null;
}

function reportResults(context: ServiceContext, results: readonly ClientResult[], fields: Record<string, unknown>, human: () => string): number {
  const failures = results.filter((result) => result.outcome === "failed");
  const failure = failures.length
    ? { ok: false, error: failures.map((result) => result.error).join("\n"), code: failures.length === 1 ? failures[0]!.code : "mcp_clients_failed" }
    : {};
  const text = context.json ? "" : human();
  if (context.json || text) context.output({ ...failure, claude_code: claudeCodeOutcome(results), clients: results, ...fields }, () => text);
  for (const result of failures) process.stderr.write(`error: ${result.error}\n`);
  return failures.length ? 1 : 0;
}

function removalText(results: readonly RemovalResult[]): string {
  return results.flatMap((result) => removalLine(result) ?? []).join("\n");
}

const mcpUninstallCommand: CommandSpec<ServiceContext> = {
  path: ["mcp", "uninstall"],
  summary: "Remove Secstant from Claude Code, Codex, VS Code or Antigravity",
  details: [
    "In a terminal, asks which clients to remove Secstant from, with the detected ones marked. --client or --all skips the question.",
    "Without a terminal and without --client or --all, removes it from Claude Code.",
    "Removes only a secstant entry that starts this executable.",
  ].join("\n"),
  options: CLIENT_OPTIONS,
  positionals: { max: 0 },
  async run(context, input) {
    const clients = await chosenClients(context, input, "Remove Secstant from which MCP clients?");
    if (clients === "interrupted") return 130;
    if (clients === null) {
      const outcome = removeFromClaudeCode(mcpLaunch());
      context.output({ claude_code: outcome }, () => removalText([{ client: "claude-code", name: "Claude Code", outcome }]));
      return 0;
    }
    if (!clients.length) return nothingChosen(context);
    const results = removeClients(clients, mcpLaunch());
    return reportResults(context, results, {}, () => removalText(results));
  },
};

const updateCommand: CommandSpec<ServiceContext> = {
  path: ["update"],
  summary: "Update secstant to the latest release",
  usage: "[version]",
  details: "With a version, installs that release.",
  positionals: { max: 1 },
  async run(context, input) {
    const executable = installedExecutable();
    if (!executable) throw new ToolError("not_installed", "secstant runs from source here, update the checkout instead");
    const requested = input.positionals[0];
    const result = await update({
      executable,
      current: cliVersion(),
      version: requested,
      onDownload: (version) => context.status.busy(`Downloading secstant ${version}`),
    });
    context.output(result, () => {
      if (result.updated) return `Updated secstant ${result.from} to ${result.to}.`;
      if (result.from !== result.to) return `secstant ${result.from} is newer than the latest release ${result.to}.`;
      return requested ? `secstant ${result.to} is already installed.` : `secstant ${result.from} is the latest version.`;
    });
  },
};

export const uninstallCommands: CommandSpec<ServiceContext>[] = [
  {
    path: ["uninstall"],
    summary: "Sign out, remove Secstant from MCP clients and delete this executable",
    details: [
      "Removes the secstant entry that starts this executable from Claude Code, Codex, VS Code and Antigravity.",
      "Also deletes the config directory. Asks for no confirmation.",
      "The Claude Desktop extension and PATH are left as they are.",
    ].join("\n"),
    positionals: { max: 0 },
    async run(context) {
      const launch = mcpLaunch();
      let services: string[] = [];
      try {
        services = storedServices();
      } catch (error) {
        context.warn(`${errorText(error)}, its tokens may remain in the OS keychain (service name: secstant)`);
      }
      const signedOut: { service: string; session_ended: boolean; tokens_removed: boolean }[] = [];
      for (const baseUrl of services) {
        const result = await context.serviceAuth(baseUrl).signOut();
        signedOut.push({ service: serviceLabel(baseUrl), session_ended: result.sessionEnded, tokens_removed: result.tokensRemoved });
      }
      const clients = removeClients(CLIENT_IDS, launch);
      const directory = configDir();
      const hadDirectory = existsSync(directory);
      rmSync(directory, { recursive: true, force: true });
      const executable = removeExecutable();
      context.output(
        {
          signed_out: signedOut,
          claude_code: claudeCodeOutcome(clients),
          clients,
          config_directory: hadDirectory ? directory : null,
          executable: executable.path,
          executable_removed: executable.removed,
        },
        () =>
          [
            ...signedOut.map(
              (entry) =>
                `Signed out of ${entry.service}.${entry.session_ended ? "" : " The session could not be ended and may stay active until it expires."}${entry.tokens_removed ? "" : " Its tokens could not be removed from the OS keychain (service name: secstant)."}`,
            ),
            ...clients.flatMap((result) => (result.outcome === "absent" ? [] : (removalLine(result) ?? []))),
            ...(hadDirectory ? [`Removed ${directory}`] : []),
            executable.path === null
              ? "No installed executable to remove (running from source)."
              : executable.removed
                ? `Removed ${executable.path}`
                : `Could not remove ${executable.path}${executable.error ? ` (${executable.error})` : ""}. Delete it yourself.`,
            "",
            "The Claude Desktop extension was not changed.",
          ].join("\n"),
      );
      for (const result of clients) if (result.outcome === "failed") context.warn(result.error!);
      return executable.path !== null && !executable.removed ? 1 : 0;
    },
  },
];

function welcome(): PanelLine[] {
  return [
    { text: `secstant ${cliVersion()}`, style: "bold" },
    { text: "Security scans for your codebase, developed by Sigma Prime.", style: "dim" },
    "",
    ["Sign in", "secstant login"],
    ["Estimate", "secstant estimate create <owner/repo> [--ref <branch|commit>]"],
    ["Scan", "secstant scan start <owner/repo> [--ref <branch|commit>]"],
    ["Results", "secstant scan show <scan-id>"],
    ["Agents", "secstant mcp install"],
    ["Commands", "secstant --help"],
  ];
}

export const customerGroup: CommandGroup<ServiceContext> = {
  prefix: [],
  summary: "Secstant CLI: scan GitHub repositories for security vulnerabilities",
  options: {
    service: { type: "string", description: "Secstant service name or base URL (overrides SECSTANT_SERVICE)", valueName: "name|url", hidden: true },
  },
  context: (input) => new ServiceContext(input),
  commands: [...authCommands, ...statusCommands, ...estimateCommands, ...scanCommands, ...pocCommands, ...pocIssueCommands, ...mcpCommands, mcpUninstallCommand, updateCommand, ...uninstallCommands],
  welcome,
  pocAccess: pocFlag,
};
