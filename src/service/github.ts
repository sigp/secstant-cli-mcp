import { ToolError } from "../kernel/errors";
import { COLLABORATOR_NOTES, replaceTokenText, targetAccessHint } from "./github-token";

export interface Repository {
  owner: string;
  name: string;
  url: string;
  key: string;
}

interface GitAdvertisement {
  refs: Map<string, string>;
  symbolicHead: string | null;
}

interface ResolvedRef {
  commitSha: string;
  refName: string | null;
}

type AdvertisementFailure = "invalid_response" | "invalid_ref" | "missing_ref";

const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPOSITORY = /^[A-Za-z0-9_.-]{1,100}$/;
const EXPECTED = "give owner/name or https://github.com/owner/name";

const ADVERTISED_REF = new RegExp("^(?:HEAD|refs/[A-Za-z0-9._/-]+(?:\\^\\{\\})?)$");
const REQUESTED_REF = new RegExp("^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$");
const OBJECT_ID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i;
const PROBE_TIMEOUT_MS = 10_000;
export const PROBE_MAX_BYTES = 7_340_032;
const USER_AGENT = "secstant-cli";

const API_TIMEOUT_MS = 10_000;

function hasControlCharacters(value: string): boolean {
  return [...value].some((character) => {
    const code = character.charCodeAt(0);
    return code <= 31 || code === 127;
  });
}

export const MAX_SCOPE_PATH_LENGTH = 512;

export function isValidScopePath(path: string): boolean {
  if (path === ".") return true;
  if (!path || path.length > MAX_SCOPE_PATH_LENGTH || path.includes("\\") || hasControlCharacters(path)) return false;
  return path.split("/").every((segment) => segment !== "" && segment !== "." && segment !== "..");
}

export function invalid(message: string): ToolError {
  return new ToolError("invalid_argument", message);
}

export function parseRepository(input: string): Repository {
  if (hasControlCharacters(input)) throw invalid(`the repository is not valid, ${EXPECTED}`);
  const raw = input.trim();
  if (!raw) throw invalid(`the repository is missing, ${EXPECTED}`);
  const withScheme = /^github\.com\//i.test(raw) ? `https://${raw}` : /^[^/]+\/[^/]+$/.test(raw) ? `https://github.com/${raw}` : raw;
  const hasExplicitPort = /^https:\/\/[^/]+:\d+(?:\/|$)/i.test(withScheme);
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw invalid(`${raw} is not a repository, ${EXPECTED}`);
  }
  if (
    parsed.protocol !== "https:" ||
    parsed.hostname.toLowerCase() !== "github.com" ||
    hasExplicitPort ||
    parsed.port ||
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash
  ) {
    throw invalid(`${raw} is not an HTTPS github.com repository, ${EXPECTED}`);
  }
  let pathname: string;
  try {
    pathname = decodeURIComponent(parsed.pathname);
  } catch {
    throw invalid(`${raw} is not a repository, ${EXPECTED}`);
  }
  if (/[\\?#]/.test(pathname) || hasControlCharacters(pathname)) throw invalid(`${raw} is not a repository, ${EXPECTED}`);
  const segments = pathname.split("/").filter(Boolean);
  if (segments.length !== 2 || segments.some((segment) => segment === "." || segment === "..")) {
    throw invalid(`${raw} does not name one owner and one repository, ${EXPECTED}`);
  }
  const owner = segments[0];
  const name = segments[1].replace(/\.git$/i, "");
  if (!OWNER.test(owner) || !REPOSITORY.test(name) || name === "." || name === "..") {
    throw invalid(`${raw} is not a valid GitHub owner and repository name, ${EXPECTED}`);
  }
  return { owner, name, url: `https://github.com/${owner}/${name}`, key: `${owner}/${name}`.toLowerCase() };
}

export function repositoryLabel(repository: Repository): string {
  return `${repository.owner}/${repository.name}`;
}

class InvalidAdvertisementError extends Error {
  readonly reason: AdvertisementFailure;

  constructor(message: string, reason: AdvertisementFailure = "invalid_response") {
    super(message);
    this.reason = reason;
  }
}

export function isObjectId(value: string): boolean {
  return OBJECT_ID.test(value);
}

export function isRequestableRef(value: string): boolean {
  return REQUESTED_REF.test(value) && !value.includes("..") && !value.endsWith("/");
}

function parseGitAdvertisement(body: Uint8Array): GitAdvertisement {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const refs = new Map<string, string>();
  let symbolicHead: string | null = null;
  let offset = 0;

  while (offset < body.byteLength) {
    const lengthText = decoder.decode(body.subarray(offset, offset + 4));
    if (!/^[0-9a-f]{4}$/i.test(lengthText)) throw new InvalidAdvertisementError("Invalid pkt-line length");
    const length = Number.parseInt(lengthText, 16);
    offset += 4;
    if (length === 0 || length === 1 || length === 2) continue;
    if (length < 4) throw new InvalidAdvertisementError("Truncated pkt-line");
    const payloadLength = length - 4;
    if (offset + payloadLength > body.byteLength) throw new InvalidAdvertisementError("Truncated pkt-line");
    const rawLine = decoder.decode(body.subarray(offset, offset + payloadLength));
    offset += payloadLength;
    const line = rawLine.replace(/\n$/, "");
    if (!line || line.startsWith("# service=")) continue;

    const nul = line.indexOf("\0");
    const declaration = nul >= 0 ? line.slice(0, nul) : line;
    const capabilities = nul >= 0 ? line.slice(nul + 1).split(" ") : [];
    const separator = declaration.indexOf(" ");
    if (separator <= 0) continue;
    const objectId = declaration.slice(0, separator);
    const refName = declaration.slice(separator + 1);
    if (!isObjectId(objectId) || !ADVERTISED_REF.test(refName)) continue;
    refs.set(refName, objectId.toLowerCase());

    const symref = capabilities.find((capability) => capability.startsWith("symref=HEAD:"));
    if (symref) symbolicHead = symref.slice("symref=HEAD:".length);
  }

  if (refs.size === 0) throw new InvalidAdvertisementError("No advertised refs");
  return { refs, symbolicHead };
}

function resolveAdvertisedRef(advertisement: GitAdvertisement, requestedRef?: string | null): ResolvedRef {
  const requested = requestedRef?.trim();
  if (!requested) {
    const commitSha = advertisement.refs.get("HEAD");
    if (!commitSha) throw new InvalidAdvertisementError("HEAD was not advertised");
    return { commitSha, refName: advertisement.symbolicHead };
  }
  if (isObjectId(requested)) return { commitSha: requested.toLowerCase(), refName: null };
  if (!isRequestableRef(requested)) throw new InvalidAdvertisementError("The requested ref is invalid", "invalid_ref");

  const branch = `refs/heads/${requested}`;
  const tag = `refs/tags/${requested}`;
  const peeledTag = `${tag}^{}`;
  const commitSha = advertisement.refs.get(branch) ?? advertisement.refs.get(peeledTag) ?? advertisement.refs.get(tag);
  if (!commitSha) throw new InvalidAdvertisementError("The requested branch, tag, or commit was not advertised", "missing_ref");
  return { commitSha, refName: advertisement.refs.has(branch) ? branch : tag };
}

export async function readLimited(response: Response, limit: number): Promise<Uint8Array> {
  const declared = Number(response.headers.get("content-length") ?? 0);
  if (declared > limit) throw new InvalidAdvertisementError("Git response exceeded the size limit");
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      throw new InvalidAdvertisementError("Git response exceeded the size limit");
    }
    chunks.push(value);
  }
  const joined = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return joined;
}

export async function rejectedTokenError(repository: Repository, fetchFn: typeof fetch = fetch): Promise<ToolError> {
  const isPublic = await readAdvertisement(repository, undefined, fetchFn).then(
    () => true,
    () => false,
  );
  const label = repositoryLabel(repository);
  return new ToolError(
    "github_token_rejected",
    `GitHub rejected the token as expired or revoked. ${isPublic ? `${label} is public, so ${replaceTokenText()}.` : `Replace it. ${targetAccessHint([repository])}`}`,
    401,
  );
}

export async function readAdvertisement(
  repository: Repository,
  token: string | undefined,
  fetchFn: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<GitAdvertisement> {
  const label = repositoryLabel(repository);
  const headers = new Headers({ Accept: "application/x-git-upload-pack-advertisement", "User-Agent": USER_AGENT });
  if (token) headers.set("Authorization", `Basic ${btoa(`x-access-token:${token}`)}`);

  const timeout = AbortSignal.timeout(PROBE_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetchFn(`${repository.url}/info/refs?service=git-upload-pack`, {
      method: "GET",
      headers,
      redirect: "manual",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
  } catch {
    throw new ToolError("github_unreachable", `GitHub could not be reached to read ${label}, try again shortly`);
  }

  if ([301, 302, 303, 307, 308].includes(response.status)) {
    throw new ToolError(
      "repository_redirected",
      `GitHub redirects ${label} (renamed or moved), give its current owner and name`,
      response.status,
    );
  }
  if ([401, 403, 404].includes(response.status)) {
    await response.body?.cancel().catch(() => undefined);
    if (token && response.status === 401) throw await rejectedTokenError(repository, fetchFn);
    throw token
      ? new ToolError(
          "github_token_rejected",
          `the GitHub token cannot read ${label}. ${targetAccessHint([repository], { notes: COLLABORATOR_NOTES, classic: true })}`,
          response.status,
        )
      : new ToolError(
          "repository_not_found",
          `${label} was not found on GitHub without a token, check the name. For a private repository, ${targetAccessHint([repository])}`,
          response.status,
        );
  }
  if (response.status === 429) {
    throw new ToolError("github_rate_limited", `GitHub is rate limiting requests for ${label}, try again later`, 429);
  }
  if (response.status >= 500) {
    throw new ToolError("github_unreachable", `GitHub is temporarily unavailable (HTTP ${response.status}), try again shortly`, response.status);
  }
  const unexpected = () => new ToolError("github_error", `GitHub returned an unexpected answer for ${label}, try again shortly`, response.status);
  if (response.status !== 200) throw unexpected();
  if (!(response.headers.get("content-type") ?? "").toLowerCase().startsWith("application/x-git-upload-pack-advertisement")) {
    throw unexpected();
  }
  try {
    return parseGitAdvertisement(await readLimited(response, PROBE_MAX_BYTES));
  } catch {
    throw unexpected();
  }
}

export function resolveRef(advertisement: GitAdvertisement, repository: Repository, ref: string | undefined): ResolvedRef {
  const label = repositoryLabel(repository);
  try {
    return resolveAdvertisedRef(advertisement, ref);
  } catch (error) {
    if (error instanceof InvalidAdvertisementError && (error.reason === "invalid_ref" || error.reason === "missing_ref")) {
      throw new ToolError("ref_not_found", `${label} has no branch or tag named ${ref?.trim()}, give a branch, a tag or a full commit SHA`);
    }
    throw new ToolError("github_error", `GitHub returned an unexpected answer for ${label}, try again shortly`);
  }
}

// Without a repository token, public reads are anonymous.
export function githubApi(url: string, token: string | undefined, fetchFn: typeof fetch = fetch): Promise<Response> {
  return fetchFn(url, {
    headers: {
      Accept: "application/vnd.github+json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      "User-Agent": USER_AGENT,
      "X-GitHub-Api-Version": "2022-11-28",
    },
    redirect: "manual",
    signal: AbortSignal.timeout(API_TIMEOUT_MS),
  });
}

// Secondary rate limits arrive as 403 with a retry-after header while the
// primary remaining counter can still be positive.
export function githubRateLimited(response: Response): boolean {
  return response.status === 429
    || (response.status === 403 && (response.headers.get("x-ratelimit-remaining") === "0" || response.headers.get("retry-after") !== null));
}

async function readTopLevelString(body: ReadableStream<Uint8Array> | null, key: string): Promise<string | null> {
  if (!body) return null;
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let depth = 0;
  let inString = false;
  let escaped = false;
  let text = "";
  let previous = "";
  let current: string | null = null;
  let closed: { text: string; afterColon: boolean } | null = null;
  let found: string | null = null;
  const keep = (char: string) => {
    if (depth === 1 && text.length < 200) text += char;
  };
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return found;
      for (const char of decoder.decode(value, { stream: true })) {
        if (inString) {
          if (escaped) {
            escaped = false;
            keep(char);
            continue;
          }
          if (char === "\\") {
            escaped = true;
            keep(char);
            continue;
          }
          if (char !== "\"") {
            keep(char);
            continue;
          }
          inString = false;
          if (depth === 1) {
            closed = { text, afterColon: previous === ":" };
            if (closed.afterColon && current === key) {
              try {
                found = JSON.parse(`"${closed.text}"`) as string;
              } catch {
                found = null;
              }
            }
          }
          previous = "\"";
          continue;
        }
        if (char === " " || char === "\n" || char === "\r" || char === "\t") continue;
        if (char === "\"") {
          inString = true;
          text = "";
          continue;
        }
        if (char === ":" && depth === 1 && closed && !closed.afterColon) current = closed.text;
        if (char === "{" || char === "[") depth += 1;
        else if (char === "}" || char === "]") depth -= 1;
        previous = char;
      }
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

export async function checkBaseIsAncestor(
  repository: Repository,
  baseSha: string,
  headSha: string,
  token: string | undefined,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  const label = repositoryLabel(repository);
  if (baseSha.toLowerCase() === headSha.toLowerCase()) {
    throw new ToolError("base_equals_head", "the base is the commit to scan, choose an earlier base");
  }
  let response: Response;
  try {
    response = await githubApi(`https://api.github.com/repos/${repository.owner}/${repository.name}/compare/${baseSha}...${headSha}?per_page=1`, token, fetchFn);
  } catch {
    throw new ToolError("github_unreachable", `GitHub could not be reached to compare the base with the commit to scan in ${label}, try again shortly`);
  }
  if (githubRateLimited(response)) {
    await response.body?.cancel().catch(() => undefined);
    throw new ToolError(
      "github_rate_limited",
      `GitHub is rate limiting comparisons${token ? "" : " made without a token"}, try again later${token ? "" : " or give a GitHub token"}`,
      response.status,
    );
  }
  if (response.status === 401) {
    await response.body?.cancel().catch(() => undefined);
    throw await rejectedTokenError(repository, fetchFn);
  }
  if (response.status === 404 || response.status === 422) {
    await response.body?.cancel().catch(() => undefined);
    throw new ToolError("base_commit_not_found", `the base commit ${baseSha.slice(0, 12)} was not found in ${label}, give a commit of this repository`, response.status);
  }
  if (response.status !== 200) {
    await response.body?.cancel().catch(() => undefined);
    throw new ToolError("github_unreachable", `GitHub is temporarily unavailable (HTTP ${response.status}), try again shortly`, response.status);
  }

  let status: string | null;
  try {
    status = await readTopLevelString(response.body, "status");
  } catch {
    throw new ToolError("github_unreachable", "GitHub's comparison could not be read, try again shortly");
  }
  if (status === "ahead") return;
  if (status === "identical") {
    throw new ToolError("base_equals_head", "the base and the commit to scan have the same content, choose an earlier base");
  }
  if (status === "behind" || status === "diverged") {
    throw new ToolError(
      "base_not_ancestor",
      "the base is not an ancestor of the commit to scan, choose an earlier commit on the same history as the base",
    );
  }
  throw new ToolError("github_error", `GitHub returned an unexpected comparison for ${label}, try again shortly`);
}
