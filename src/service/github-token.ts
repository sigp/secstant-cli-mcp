import { execFile } from "node:child_process";

export type TokenSource = "env" | "gh";
export type Surface = "cli" | "mcp";

export interface ReviewToken {
  token: string;
  source: TokenSource;
}

export type GhOutcome = { kind: "token"; token: string } | { kind: "missing" } | { kind: "not_logged_in" };
export type GhRunner = () => Promise<GhOutcome>;
export type GhExec = (file: string) => Promise<{ missing: boolean; stdout: string | null }>;

export interface RepositoryName {
  owner: string;
  name: string;
}

const REVIEW_ENV = "SECSTANT_REVIEW_GITHUB_TOKEN";
const GH_TIMEOUT_MS = 5000;
const GH_FALLBACKS = ["/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh"];
const TOKEN_CHARACTERS = /^[A-Za-z0-9_]+$/;
const FINE_GRAINED_PAGE = "https://github.com/settings/personal-access-tokens/new";
const CLASSIC_PAGE = "https://github.com/settings/tokens/new";
const USE = "for Secstant scans and PoC jobs";

const execGh: GhExec = (file) =>
  new Promise((resolve) => {
    try {
      execFile(file, ["auth", "token", "--hostname", "github.com"], { timeout: GH_TIMEOUT_MS, windowsHide: true, maxBuffer: 64 * 1024 }, (error, stdout) => {
        if (error) resolve({ missing: (error as NodeJS.ErrnoException).code === "ENOENT", stdout: null });
        else resolve({ missing: false, stdout: String(stdout) });
      });
    } catch {
      resolve({ missing: true, stdout: null });
    }
  });

export function ghRunnerWith(exec: GhExec): GhRunner {
  return async () => {
    for (const file of ["gh", ...GH_FALLBACKS]) {
      const result = await exec(file).catch(() => ({ missing: false, stdout: null }));
      if (result.missing) continue;
      const token = result.stdout?.trim() ?? "";
      return TOKEN_CHARACTERS.test(token) ? { kind: "token", token } : { kind: "not_logged_in" };
    }
    return { kind: "missing" };
  };
}

let runner: GhRunner = ghRunnerWith(execGh);
let pending: Promise<GhOutcome> | null = null;
let cachedToken: string | null = null;
let lastOutcome: GhOutcome["kind"] | null = null;
let surface: Surface = "cli";

export function setGhRunner(next: GhRunner | null): void {
  runner = next ?? ghRunnerWith(execGh);
  invalidateGhToken();
  lastOutcome = null;
}

export function setSurface(next: Surface): void {
  surface = next;
}

export function invalidateGhToken(): void {
  cachedToken = null;
  pending = null;
}

export async function resolveReviewToken(): Promise<ReviewToken | undefined> {
  const fromEnv = process.env[REVIEW_ENV]?.trim();
  if (fromEnv) return { token: fromEnv, source: "env" };
  if (cachedToken) return { token: cachedToken, source: "gh" };
  pending ??= runner().catch((): GhOutcome => ({ kind: "not_logged_in" }));
  const started = pending;
  const outcome = await started;
  lastOutcome = outcome.kind;
  if (outcome.kind === "token") {
    if (pending === started) cachedToken = outcome.token;
    return { token: outcome.token, source: "gh" };
  }
  if (pending === started) pending = null;
  return undefined;
}

export function refusedMessage(source: TokenSource): string {
  return source === "env"
    ? `GitHub refused ${REVIEW_ENV}, set a valid token or unset it to use the gh login`
    : `GitHub refused the token from gh auth token. Run gh auth login again, or set ${REVIEW_ENV}. If GH_TOKEN or GITHUB_TOKEN is exported it overrides the gh login, so unset it`;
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

export function classicTokenLink(owners: readonly string[]): string {
  const description = `Secstant classic ${owners.join(" ")}`.slice(0, 40);
  return `${CLASSIC_PAGE}?scopes=repo&description=${encodeURIComponent(description)}`;
}

export function reviewTokenLink(repository: string): string {
  const owner = repository.split("/")[0];
  return tokenLink({
    name: `Secstant review ${owner}`,
    description: `Review repository issues ${USE}`,
    owner,
    permissions: { issues: "write" },
  });
}

export function targetTokenLink(owner: string, _name?: string): string {
  return tokenLink({ name: `Secstant read ${owner}`, description: `Read private repositories ${USE}`, owner, permissions: { contents: "read" } });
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
  notes?: readonly string[];
  classic?: boolean;
}

export function targetAccessHint(repositories: readonly RepositoryName[], options: HintOptions = {}): string {
  const names = [...new Set(repositories.map((repository) => `${repository.owner}/${repository.name}`))];
  const owners = [...new Set(repositories.map((repository) => repository.owner))];
  const pick = names.length === 0 ? "select the repository" : names.length === 1 ? `select only ${names[0]}` : `select all of ${wordList(names)}`;
  const sentences = [`Create a token with read access to the contents of ${names.length === 0 ? "the repository" : names.length === 1 ? names[0] : `all of ${wordList(names)}`} with the link at the end of this message, ${pick} on that page, generate it and ${setTokenText()}`];
  if (owners.length > 1) sentences.push("A fine-grained token covers one owner, so create one per owner or use the classic token link");
  for (const note of options.notes ?? []) sentences.push(note);
  const text = `${sentences.join(". ")}.`;
  const links: string[] = [];
  if (owners.length === 0) links.push(`Fine-grained token ${tokenLink({ name: "Secstant read access", description: `Read private repositories ${USE}`, permissions: { contents: "read" } })}`);
  for (const owner of owners) {
    const own = names.filter((name) => name.startsWith(`${owner}/`));
    links.push(`Fine-grained token for ${wordList(own)} ${targetTokenLink(owner)}`);
  }
  if (owners.length > 1 || options.classic) links.push(`Classic token ${classicTokenLink(owners.length > 0 ? owners : ["access"])}`);
  return `${text} ${links.join(" ")}`;
}

export const COLLABORATOR_NOTES = [
  "A token for an organisation that requires approval works once an owner approves it",
  "Outside collaborators on an organisation repository need the classic token",
] as const;

export function reviewTokenMissingMessage(repository: string | null): string {
  const fix = lastOutcome === "missing" ? `install the GitHub CLI and run gh auth login, or set ${REVIEW_ENV}` : `run gh auth login, or set ${REVIEW_ENV}`;
  const name = repository ?? "the review repository";
  const link = repository ? reviewTokenLink(repository) : `${FINE_GRAINED_PAGE}?issues=write`;
  return `no review token found, ${fix}. A token needs Issues read and write on ${name}, so create one with the link at the end of this message and select ${name} on that page ${link}`;
}

export function repositoryNamesOf(references: readonly (string | null | undefined)[]): RepositoryName[] {
  const found: RepositoryName[] = [];
  for (const reference of references) {
    const match = /(?:github\.com[/:])?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/*$/.exec(reference?.trim() ?? "");
    if (match && !found.some((entry) => entry.owner === match[1] && entry.name === match[2])) found.push({ owner: match[1], name: match[2] });
  }
  return found;
}
