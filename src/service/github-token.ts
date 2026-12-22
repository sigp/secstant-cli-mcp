import { execFile } from "node:child_process";
import { ToolError } from "../kernel/errors";

export type TokenSource = "env" | "gh";
export type Surface = "cli" | "mcp";

export interface ReviewToken {
  token: string;
  source: TokenSource;
}

export type GhOutcome = { kind: "token"; token: string } | { kind: "missing" } | { kind: "not_logged_in" } | { kind: "timeout" } | { kind: "disabled" };
export type GhRunner = () => Promise<GhOutcome>;
export type GhExec = (file: string) => Promise<{ missing: boolean; stdout: string | null; timedOut?: boolean }>;

export interface RepositoryName {
  owner: string;
  name: string;
}

const REVIEW_ENV = "SECSTANT_REVIEW_GITHUB_TOKEN";
const GH_TIMEOUT_MS = 5000;
const NEGATIVE_TTL_MS = 30_000;
const GH_FALLBACKS = ["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"];
const TOKEN_CHARACTERS = /^[A-Za-z0-9_]+$/;
const FINE_GRAINED_PAGE = "https://github.com/settings/personal-access-tokens/new";
const CLASSIC_PAGE = "https://github.com/settings/tokens/new";
const USE = "for Secstant scans and PoC jobs";

const execGh: GhExec = (file) =>
  new Promise((resolve) => {
    try {
      execFile(file, ["auth", "token", "--hostname", "github.com"], { timeout: GH_TIMEOUT_MS, windowsHide: true, maxBuffer: 64 * 1024 }, (error, stdout) => {
        if (error) resolve({ missing: (error as NodeJS.ErrnoException).code === "ENOENT", stdout: null, timedOut: error.killed === true });
        else resolve({ missing: false, stdout: String(stdout) });
      });
    } catch {
      resolve({ missing: true, stdout: null });
    }
  });

export function ghRunnerWith(exec: GhExec): GhRunner {
  return async () => {
    for (const file of ["gh", ...GH_FALLBACKS]) {
      const result = await exec(file).catch(() => ({ missing: false, stdout: null as string | null, timedOut: false }));
      if (result.missing) continue;
      if (result.timedOut) return { kind: "timeout" };
      const token = result.stdout?.trim() ?? "";
      return TOKEN_CHARACTERS.test(token) ? { kind: "token", token } : { kind: "not_logged_in" };
    }
    return { kind: "missing" };
  };
}

const loginOff = (): boolean => ["off", "0", "false", "no"].includes(process.env.SECSTANT_GH_LOGIN?.trim().toLowerCase() ?? "");
const realRunner: GhRunner = async () => (loginOff() ? { kind: "disabled" } : ghRunnerWith(execGh)());

let defaultRunner: GhRunner = realRunner;
let runner: GhRunner = defaultRunner;
let pending: Promise<GhOutcome> | null = null;
let cachedToken: string | null = null;
let rejectedToken: string | null = null;
let negative: { until: number } | null = null;
let lastOutcome: GhOutcome["kind"] | "rejected" | null = null;
let surface: Surface = "cli";
let clock: () => number = () => Date.now();

export function setDefaultGhRunner(next: GhRunner): void {
  defaultRunner = next;
  runner = next;
}

export function setGhRunner(next: GhRunner | null): void {
  runner = next ?? defaultRunner;
  resetGhState();
}

export function resetGhState(): void {
  invalidateGhToken();
  negative = null;
  rejectedToken = null;
  lastOutcome = null;
}

export function setClock(next: (() => number) | null): void {
  clock = next ?? (() => Date.now());
}

export function setSurface(next: Surface): void {
  surface = next;
}

export function invalidateGhToken(): void {
  cachedToken = null;
  pending = null;
  negative = null;
}

export function rememberRejectedGhToken(value: string): void {
  rejectedToken = value;
  lastOutcome = "rejected";
}

export function rejectedGhNote(): string {
  return lastOutcome === "rejected" ? " GitHub refused the token from the gh login, run gh auth login to fix it." : "";
}

export function checkedToken(value: string | undefined | null, name: string): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed) return undefined;
  if (!/^[\x21-\x7E]+$/.test(trimmed)) throw new ToolError("invalid_token", `${name} must be visible ASCII characters with no spaces or line breaks, set it to the token alone`);
  return trimmed;
}

export async function resolveReviewToken(): Promise<ReviewToken | undefined> {
  const fromEnv = checkedToken(process.env[REVIEW_ENV], REVIEW_ENV);
  if (fromEnv) return { token: fromEnv, source: "env" };
  if (cachedToken) return { token: cachedToken, source: "gh" };
  if (negative && clock() < negative.until) {
    lastOutcome = "timeout";
    return undefined;
  }
  pending ??= runner().catch((): GhOutcome => ({ kind: "not_logged_in" }));
  const started = pending;
  const outcome = await started;
  if (pending === started) pending = null;
  if (outcome.kind === "timeout") negative = { until: clock() + NEGATIVE_TTL_MS };
  if (outcome.kind !== "token") {
    lastOutcome = outcome.kind;
    return undefined;
  }
  if (outcome.token === rejectedToken) {
    lastOutcome = "rejected";
    return undefined;
  }
  rejectedToken = null;
  lastOutcome = "token";
  cachedToken = outcome.token;
  return { token: outcome.token, source: "gh" };
}

function restartNote(): string {
  return surface === "mcp" ? " Changing SECSTANT_REVIEW_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN needs a restart of the MCP server, and a new gh login does not." : "";
}

export function refusedMessage(source: TokenSource): string {
  return source === "env"
    ? `GitHub refused ${REVIEW_ENV}, set a valid token or unset it to use the gh login.${restartNote()}`
    : `GitHub refused the token from gh auth token. Run gh auth login again, or set ${REVIEW_ENV}. If GH_TOKEN or GITHUB_TOKEN is exported it overrides the gh login, so unset it.${restartNote()}`;
}

export interface TokenLink {
  name: string;
  description: string;
  owner?: string;
  permissions: Record<string, "read" | "write">;
  expiresIn?: number;
}

export function tokenLink(link: TokenLink): string {
  const params = new URLSearchParams({ name: link.name.slice(0, 40), description: link.description });
  if (link.owner) params.set("target_name", link.owner);
  params.set("expires_in", String(link.expiresIn ?? 30));
  for (const [permission, access] of Object.entries(link.permissions)) params.set(permission, access);
  return `${FINE_GRAINED_PAGE}?${params.toString()}`;
}

function stamp(): string {
  const now = new Date(clock());
  const two = (value: number) => String(value).padStart(2, "0");
  return `${two(now.getMonth() + 1)}${two(now.getDate())}-${two(now.getHours())}${two(now.getMinutes())}`;
}

function stampedName(prefix: string, owners: string): string {
  const suffix = ` ${stamp()}`;
  return `${prefix}${owners.slice(0, Math.max(0, 40 - prefix.length - suffix.length))}${suffix}`;
}

export function classicTokenLink(owners: readonly string[]): string {
  return `${CLASSIC_PAGE}?scopes=repo&description=${encodeURIComponent(stampedName("Secstant classic ", owners.join(" ")))}`;
}

export function reviewTokenLink(repository: string): string {
  const owner = repository.split("/")[0];
  return tokenLink({
    name: stampedName("Secstant review ", owner),
    description: `Review repository issues ${USE}`,
    owner,
    permissions: { issues: "write" },
  });
}

export function targetTokenLink(owner: string, _name?: string): string {
  return tokenLink({ name: stampedName("Secstant read ", owner), description: `Read private repositories ${USE}`, owner, permissions: { contents: "read" } });
}

function wordList(items: readonly string[]): string {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

function setTokenText(): string {
  return surface === "mcp" ? "set it as SECSTANT_GITHUB_TOKEN in the MCP server's environment and restart the server" : "set it as SECSTANT_GITHUB_TOKEN or pass it with --token";
}

export function replaceTokenText(): string {
  return surface === "mcp"
    ? "unset SECSTANT_GITHUB_TOKEN in the MCP server's environment, or replace it, and restart the server"
    : "unset SECSTANT_GITHUB_TOKEN, leave out --token, or replace the token";
}

export interface HintOptions {
  scope?: string;
  notes?: readonly string[];
  classic?: boolean;
}

export function targetAccessHint(repositories: readonly RepositoryName[], options: HintOptions = {}): string {
  const names = [...new Set(repositories.map((repository) => `${repository.owner}/${repository.name}`))];
  const owners = [...new Set(repositories.map((repository) => repository.owner))];
  const all = names.length === 0 ? "the repository" : names.length === 1 ? names[0] : `all of ${wordList(names)}`;
  const pick = names.length === 0 ? "select the repository" : names.length === 1 ? `select only ${names[0]}` : `select all of ${wordList(names)}`;
  const sentences = [`Create a token with read access to the contents of ${all} with the link in this message, ${pick} on that page, generate it and ${setTokenText()}`];
  if (owners.length > 1) sentences.push(`One token serves ${options.scope ?? "this request"} and a fine-grained token covers one owner, so use the classic token link to cover all of them`);
  for (const note of options.notes ?? []) sentences.push(note);
  const links: string[] = [];
  if (owners.length === 0) links.push(`Fine-grained token ${tokenLink({ name: stampedName("Secstant read ", "access"), description: `Read private repositories ${USE}`, permissions: { contents: "read" } })}`);
  for (const owner of owners) {
    const own = names.filter((name) => name.startsWith(`${owner}/`));
    links.push(`Fine-grained token for ${wordList(own)} ${targetTokenLink(owner)}`);
  }
  if (owners.length > 1 || options.classic) {
    links.push(`Classic token, its repo scope lets the token read and write every repository the account can reach and the CLI sends it to Secstant with the job ${classicTokenLink(owners.length > 0 ? owners : ["access"])}`);
  }
  return `${sentences.join(". ")}. ${links.join(" ")}`;
}

export const COLLABORATOR_NOTES = [
  "A token for an organisation that requires approval works once an owner approves it",
  "Outside collaborators on an organisation repository need the classic token",
] as const;

export function reviewTokenMissingMessage(repository: string | null): string {
  const fix =
    lastOutcome === "disabled"
      ? `SECSTANT_GH_LOGIN=off stops Secstant using gh, so set ${REVIEW_ENV}`
      : lastOutcome === "missing"
      ? `install the GitHub CLI and run gh auth login, or set ${REVIEW_ENV}`
      : lastOutcome === "timeout"
        ? `gh did not answer within ${GH_TIMEOUT_MS / 1000} seconds and Secstant tries gh again after ${NEGATIVE_TTL_MS / 1000} seconds, run gh auth status to check it, or set ${REVIEW_ENV}`
        : lastOutcome === "rejected"
          ? `the gh login's token was refused by GitHub, run gh auth login again, or set ${REVIEW_ENV}`
          : `run gh auth login, or set ${REVIEW_ENV}`;
  const name = repository ?? "the review repository";
  const link = repository ? reviewTokenLink(repository) : `${FINE_GRAINED_PAGE}?issues=write`;
  const restart = surface === "mcp" ? " Changing SECSTANT_REVIEW_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN needs a restart of the MCP server, and a new gh login does not." : "";
  return `no review token found, ${fix}. A token needs Issues read and write on ${name}, so create one with the link in this message and select ${name} on that page.${restart} ${link}`;
}

export function repositoryNamesOf(references: readonly (string | null | undefined)[]): RepositoryName[] {
  const found: RepositoryName[] = [];
  for (const reference of references) {
    const text = reference?.trim() ?? "";
    const match = /^(?:https:\/\/github\.com\/)?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/.exec(text);
    if (match && !found.some((entry) => entry.owner === match[1] && entry.name === match[2])) found.push({ owner: match[1], name: match[2] });
  }
  return found;
}
