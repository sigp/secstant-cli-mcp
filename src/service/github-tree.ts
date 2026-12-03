import { PROBE_MAX_BYTES, githubApi, githubRateLimited, isValidScopePath, readLimited, type Repository } from "./github";

// Size is GitHub's blob byte count and submodule the gitlink's pinned commit, both kept
// for the token estimate.
export interface TreeEntry {
  path: string;
  type: "directory" | "file";
  size?: number;
  submodule?: { sha: string };
}

interface TreeListing {
  entries: TreeEntry[];
  truncated: boolean;
}

type TreeResult =
  | ({ ok: true } & TreeListing)
  | {
    ok: false;
    code: "credentials_required_or_not_found" | "github_token_rejected" | "github_rate_limited" | "github_unreachable" | "repository_tree_invalid" | "repository_tree_too_large";
    retryable: boolean;
  };

function parseTreeResponse(value: unknown): TreeListing | null {
  const { tree, truncated } = (value ?? {}) as { tree?: unknown; truncated?: unknown };
  if (!Array.isArray(tree)) return null;
  const entries: TreeEntry[] = [];
  for (const item of tree) {
    const { path, type, size, sha } = (item ?? {}) as { path?: unknown; type?: unknown; size?: unknown; sha?: unknown };
    // Submodule gitlinks (type "commit") are selectable leaves like files, so
    // a chosen submodule path is not rejected as nonexistent.
    if (typeof path !== "string" || (type !== "blob" && type !== "tree" && type !== "commit") || !isValidScopePath(path)) continue;
    const entry: TreeEntry = { path, type: type === "tree" ? "directory" : "file" };
    if (type === "blob" && typeof size === "number" && Number.isSafeInteger(size) && size >= 0) entry.size = size;
    if (type === "commit" && typeof sha === "string" && /^[0-9a-f]{40}$/i.test(sha)) entry.submodule = { sha };
    entries.push(entry);
  }
  return { entries, truncated: truncated === true };
}

async function readCappedText(response: Response, maxBytes: number): Promise<string | null> {
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(await readLimited(response, maxBytes));
  } catch {
    return null;
  }
}

const FILE_MAX_BYTES = 262_144;

// A small text file (e.g. .gitmodules) at a commit. `missing` means the commit has no
// such file; other failures say whether a retry could succeed.
export async function fetchRepositoryFile(
  repository: Repository,
  commitSha: string,
  path: string,
  token?: string,
): Promise<{ ok: true; text: string } | { ok: false; missing: boolean; retryable: boolean; rateLimited?: boolean }> {
  let response: Response;
  try {
    response = await githubApi(`https://api.github.com/repos/${repository.owner}/${repository.name}/contents/${path.split("/").map(encodeURIComponent).join("/")}?ref=${commitSha}`, token);
  } catch {
    return { ok: false, missing: false, retryable: true };
  }
  if (response.status === 404) return { ok: false, missing: true, retryable: false };
  if (githubRateLimited(response)) return { ok: false, missing: false, retryable: true, rateLimited: true };
  if (response.status !== 200) return { ok: false, missing: false, retryable: response.status >= 500 };
  const body = await readCappedText(response, FILE_MAX_BYTES);
  try {
    const { content, encoding } = JSON.parse(body ?? "") as { content?: unknown; encoding?: unknown };
    if (typeof content !== "string" || encoding !== "base64") return { ok: false, missing: false, retryable: false };
    return { ok: true, text: Buffer.from(content, "base64").toString("utf8") };
  } catch {
    return { ok: false, missing: false, retryable: false };
  }
}

export async function fetchRepositoryTree(repository: Repository, commitSha: string, token?: string): Promise<TreeResult> {
  let response: Response;
  try {
    response = await githubApi(`https://api.github.com/repos/${repository.owner}/${repository.name}/git/trees/${commitSha}?recursive=1`, token);
  } catch {
    return { ok: false, code: "github_unreachable", retryable: true };
  }
  if (githubRateLimited(response)) return { ok: false, code: "github_rate_limited", retryable: true };
  if (response.status === 401) return { ok: false, code: "github_token_rejected", retryable: false };
  if (response.status === 403 || response.status === 404 || (response.status >= 300 && response.status < 400)) {
    return { ok: false, code: "credentials_required_or_not_found", retryable: false };
  }
  if (response.status !== 200) return { ok: false, code: "github_unreachable", retryable: true };
  const text = await readCappedText(response, PROBE_MAX_BYTES);
  if (text === null) return { ok: false, code: "repository_tree_too_large", retryable: false };
  let listing: TreeListing | null = null;
  try {
    listing = parseTreeResponse(JSON.parse(text));
  } catch {
    listing = null;
  }
  if (!listing) return { ok: false, code: "repository_tree_invalid", retryable: false };
  return { ok: true, ...listing };
}
