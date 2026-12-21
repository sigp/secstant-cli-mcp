import { ToolError } from "../kernel/errors";
import { COLLABORATOR_NOTES, targetAccessHint, type RepositoryName } from "./github-token";
import { estimationFiles, submodulesToPrice } from "./estimation-files";
import { parseRepository, readAdvertisement, rejectedTokenError, repositoryLabel, type Repository } from "./github";
import { fetchRepositoryFile, fetchRepositoryTree, type TreeEntry } from "./github-tree";

const MAX_SUBMODULES = 20;
const MAX_SUBMODULE_DEPTH = 3;
const deepHint = (option: string) => `ask for a deep estimate (${option})`;

function rateLimited(token: string | undefined): ToolError {
  return new ToolError(
    "github_rate_limited",
    `GitHub is rate limiting file listings${token ? "" : " made without a token"}, try again later${token ? "" : " or set SECSTANT_GITHUB_TOKEN"}`,
    429,
  );
}

class UnreadableSubmodule extends Error {
  constructor(readonly repository: Repository, readonly subject: string) {
    super(`${subject} cannot be read`);
  }
}

class GitmodulesError extends Error {
  constructor(readonly line: number) {
    super(`.gitmodules line ${line} cannot be read by git`);
  }
}

const CONFIG_ESCAPES: Record<string, string> = { "\\": "\\", "\"": "\"", n: "\n", t: "\t", b: "\b" };

const isConfigSpace = (char: string) => char === " " || char === "\t" || char === "\n" || char === "\r";
const isKeyChar = (char: string) => /[A-Za-z0-9-]/.test(char);

class ConfigReader {
  position = 0;
  constructor(readonly text: string) {}

  get done(): boolean {
    return this.position >= this.text.length;
  }

  peek(): string {
    return this.done ? "\n" : this.text[this.position]!;
  }

  next(): string {
    const char = this.peek();
    this.position += 1;
    return char;
  }

  skipLine(): void {
    while (!this.done && this.next() !== "\n");
  }

  // The section name after "[", in the form git builds its keys from, or null for a bad header.
  header(): string | null {
    let base = "";
    for (;;) {
      if (this.done) return null;
      const char = this.next();
      if (char === "]") return base === "" ? null : base;
      if (/[A-Za-z0-9.-]/.test(char)) base += char.toLowerCase();
      else if (char === " " || char === "\t" || char === "\r") break;
      else return null;
    }
    let char: string;
    do {
      if (this.done) return null;
      char = this.next();
      if (char === "\n") return null;
    } while (char === " " || char === "\t" || char === "\r");
    if (char !== "\"") return null;
    let name = "";
    for (;;) {
      if (this.done) return null;
      char = this.next();
      if (char === "\n") return null;
      if (char === "\"") break;
      if (char === "\\") {
        if (this.done) return null;
        char = this.next();
        if (char === "\n") return null;
      }
      name += char;
    }
    return this.next() === "]" ? `${base}.${name}` : null;
  }

  // A value starting just after "=", read the way git reads it, or null where git rejects it.
  value(): string | null {
    let value = "";
    let quoted = false;
    let comment = false;
    let spaces = 0;
    for (;;) {
      if (this.done) return quoted ? null : value;
      let char = this.next();
      if (char === "\n") return quoted ? null : value;
      if (comment) continue;
      if (!quoted) {
        if (isConfigSpace(char)) {
          if (value) spaces += 1;
          continue;
        }
        if (char === "#" || char === ";") {
          comment = true;
          continue;
        }
      }
      value += " ".repeat(spaces);
      spaces = 0;
      if (char === "\\") {
        char = this.next();
        if (char === "\n") continue;
        const escaped = CONFIG_ESCAPES[char];
        if (escaped === undefined) return null;
        value += escaped;
        continue;
      }
      if (char === "\"") {
        quoted = !quoted;
        continue;
      }
      value += char;
    }
  }
}

const VALUE_REQUIRED_KEYS = new Set(["path", "url", "update", "branch", "ignore"]);

// Read submodule URLs from .gitmodules using Git syntax. Merge keys for the same
// submodule across sections, match paths exactly, and report malformed entries.
function parseGitmodules(text: string): Map<string, string> {
  const reader = new ConfigReader(text.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n"));
  const submodules = new Map<string, { path?: string; url?: string }>();
  let section = "";
  const fail = (start: number): never => {
    throw new GitmodulesError(reader.text.slice(0, start).split("\n").length);
  };
  while (!reader.done) {
    const char = reader.peek();
    if (isConfigSpace(char)) {
      reader.next();
      continue;
    }
    if (char === "#" || char === ";") {
      reader.skipLine();
      continue;
    }
    const start = reader.position;
    if (char === "[") {
      reader.next();
      const base = reader.header();
      if (base === null) return fail(start);
      section = base;
      continue;
    }
    if (!/[A-Za-z]/.test(char)) return fail(start);
    let key = "";
    while (!reader.done && isKeyChar(reader.peek())) key += reader.next().toLowerCase();
    while (!reader.done && (reader.peek() === " " || reader.peek() === "\t")) reader.next();
    if (reader.done || reader.peek() === "\n") {
      if (section.startsWith("submodule.") && VALUE_REQUIRED_KEYS.has(key)) return fail(start);
      continue;
    }
    if (reader.next() !== "=") return fail(start);
    const value = reader.value();
    if (value === null) return fail(start);
    if (!section.startsWith("submodule.") || (key !== "path" && key !== "url")) continue;
    const name = section.slice("submodule.".length);
    submodules.set(name, { ...submodules.get(name), [key]: value });
  }
  const modules = new Map<string, string>();
  for (const { path, url } of submodules.values()) {
    if (path && url) modules.set(path, url.trim());
  }
  return modules;
}

// The GitHub repository a submodule url points at, resolving relative urls against the
// parent repository. Null for anything that is not a github.com repository.
function submoduleRepository(url: string, parent: Repository): Repository | null {
  let candidate = url.trim();
  if (candidate.startsWith("./") || candidate.startsWith("../")) candidate = new URL(candidate, `${parent.url}/`).href;
  const scp = /^git@github\.com:(.+)$/i.exec(candidate);
  if (scp) candidate = `https://github.com/${scp[1]}`;
  candidate = candidate.replace(/^(?:ssh:\/\/git@|git:\/\/|http:\/\/)github\.com\//i, "https://github.com/");
  try {
    return parseRepository(candidate.replace(/\/+$/, ""));
  } catch {
    return null;
  }
}

async function listRepository(
  repository: Repository,
  commitSha: string,
  token: string | undefined,
  deepOption: string,
  submodulePath?: string,
): Promise<TreeEntry[]> {
  const label = repositoryLabel(repository);
  let tree = await fetchRepositoryTree(repository, commitSha, token);
  // An App or PAT token scoped to the parent may not reach a public submodule.
  if (!tree.ok && submodulePath && token
    && (tree.code === "credentials_required_or_not_found" || tree.code === "github_token_rejected")) {
    tree = await fetchRepositoryTree(repository, commitSha);
  }
  const subject = submodulePath ? `submodule ${submodulePath}` : null;
  if (!tree.ok) {
    if (tree.code === "github_rate_limited") throw rateLimited(token);
    if (tree.retryable) {
      throw new ToolError("github_unreachable", `GitHub could not be reached to list the files of ${label}, try again shortly`);
    }
    if (subject) {
      if (tree.code === "credentials_required_or_not_found" || tree.code === "github_token_rejected") throw new UnreadableSubmodule(repository, subject);
      throw new ToolError(
        "submodule_not_priced",
        `${subject} (${repository.key}) could not be listed, give a scope without it or ${deepHint(deepOption)}`,
      );
    }
    if (tree.code === "repository_tree_too_large") {
      throw new ToolError(tree.code, `the file listing of ${label} is too large to count for the estimate, ${deepHint(deepOption)}`);
    }
    if (tree.code === "repository_tree_invalid") {
      throw new ToolError(tree.code, `GitHub returned an invalid file listing for ${label}, try again shortly`);
    }
    if (tree.code === "github_token_rejected") {
      throw await rejectedTokenError(repository);
    }
    throw new ToolError(
      tree.code,
      token
        ? `the GitHub token cannot list the files of ${label} at commit ${commitSha.slice(0, 12)}, check the commit and the token's read access. ${targetAccessHint([repository], { notes: COLLABORATOR_NOTES, classic: true })}`
        : `GitHub has no file listing of ${label} at commit ${commitSha.slice(0, 12)} without a token, check the commit. For a private repository, ${targetAccessHint([repository])}`,
    );
  }
  if (tree.truncated) {
    throw subject
      ? new ToolError("submodule_not_priced", `${subject} is too large to count for the estimate, give a scope without it or ${deepHint(deepOption)}`)
      : new ToolError("repository_tree_truncated", `the file listing of ${label} is too large to count for the estimate, ${deepHint(deepOption)}`);
  }
  return tree.entries;
}

// Validate each selected path and collect the files used by the fast estimate,
// including eligible submodules. Estimate token counts from file sizes.
export async function collectEstimationFiles(
  repository: Repository,
  commitSha: string,
  scopePaths: string[],
  token?: string,
  deepOption = "--deep-estimate",
): Promise<Array<{ path: string; tokens: number }>> {
  const entries = await listRepository(repository, commitSha, token, deepOption);
  const known = new Set(entries.map((entry) => entry.path));
  const missing = scopePaths.filter((path) => !known.has(path));
  if (missing.length > 0) {
    throw new ToolError("scope_path_not_found", `not found in ${repositoryLabel(repository)} at commit ${commitSha.slice(0, 12)}: ${missing.join(", ")}`);
  }

  const all: TreeEntry[] = [...entries];
  const gitmodules = new Map<string, Map<string, string>>();
  const owners = new Map<string, { repository: Repository; commitSha: string; prefix: string; depth: number }>();
  const context = { repository, commitSha, prefix: "", depth: 0 };
  const queue = submodulesToPrice(all, scopePaths).map((entry) => ({ entry, parent: context }));
  const unreadable: { repository: Repository; path: string }[] = [];
  let listed = 0;
  while (queue.length > 0) {
    const { entry, parent } = queue.shift()!;
    listed += 1;
    if (listed > MAX_SUBMODULES || parent.depth >= MAX_SUBMODULE_DEPTH) {
      throw new ToolError("submodule_not_priced", `this scope has too many nested submodules to count for the estimate, give a narrower scope or ${deepHint(deepOption)}`);
    }
    const parentKey = `${parent.repository.key}@${parent.commitSha}`;
    let modules = gitmodules.get(parentKey);
    if (!modules) {
      const file = await fetchRepositoryFile(parent.repository, parent.commitSha, ".gitmodules", token);
      if (!file.ok && file.rateLimited) throw rateLimited(token);
      if (!file.ok && file.retryable) {
        throw new ToolError("github_unreachable", `GitHub could not be reached to read ${parent.prefix}.gitmodules, try again shortly`);
      }
      try {
        modules = file.ok ? parseGitmodules(file.text) : new Map();
      } catch (error) {
        if (!(error instanceof GitmodulesError)) throw error;
        throw new ToolError("gitmodules_invalid", `${parent.prefix}.gitmodules line ${error.line} is not valid, fix the file`);
      }
      gitmodules.set(parentKey, modules);
    }
    const relative = entry.path.slice(parent.prefix.length);
    const url = modules.get(relative);
    const target = url ? submoduleRepository(url, parent.repository) : null;
    if (!target) {
      throw new ToolError(
        "submodule_not_priced",
        `submodule ${entry.path} is not a GitHub repository, give a scope without it or ${deepHint(deepOption)}`,
      );
    }
    let inner: TreeEntry[];
    try {
      inner = await listRepository(target, entry.submodule!.sha, token, deepOption, entry.path);
    } catch (error) {
      if (!(error instanceof UnreadableSubmodule)) throw error;
      unreadable.push({ repository: target, path: entry.path });
      continue;
    }
    const prefixed = inner.map((child) => ({ ...child, path: `${entry.path}/${child.path}` }));
    all.push(...prefixed);
    const owner = { repository: target, commitSha: entry.submodule!.sha, prefix: `${entry.path}/`, depth: parent.depth + 1 };
    owners.set(entry.path, owner);
    for (const nested of submodulesToPrice(all, scopePaths)) {
      if (nested.path.startsWith(owner.prefix) && !owners.has(nested.path) && !queue.some((item) => item.entry.path === nested.path)) {
        queue.push({ entry: nested, parent: owner });
      }
    }
  }

  if (unreadable.length > 0) {
    const named: RepositoryName[] = unreadable.map((entry) => entry.repository);
    if (token && (await readAdvertisement(repository, undefined).then(() => false, () => true))) named.unshift(repository);
    throw new ToolError(
      "submodule_not_priced",
      `${unreadable.map((entry) => `submodule ${entry.path} (${entry.repository.key})`).join(", ")} could not be listed, give a scope without ${unreadable.length === 1 ? "it" : "them"} or ${deepHint(deepOption)}. For private submodules, ${targetAccessHint(named, { scope: "this estimate" })}`,
    );
  }

  const files = estimationFiles(all, scopePaths);
  if (files.length === 0) {
    throw new ToolError(
      "no_estimable_files",
      "the scope has no Python, TypeScript, Rust, Go or Solidity source files",
    );
  }
  return files;
}
