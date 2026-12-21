import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { ToolError } from "../kernel/errors";

export const THREAT_MODEL_DOCUMENTS = ["trust-boundaries.md", "impact.md", "testing-configuration.md"] as const;

export interface Checkout {
  top: string;
  repository: string;
  ref: string;
  commitSha: string;
}

export interface Submodule {
  key: string;
  path: string;
  url: string;
  repository: string | null;
  cloneUrl: string | null;
  commitSha: string;
  worktreeCommitSha: string | null;
}

interface GitResult {
  ok: boolean;
  status: number | null;
  stdout: string;
  stderr: string;
}

const SHA = /^[0-9a-f]{40}$/;

export function git(cwd: string, args: readonly string[]): GitResult {
  const result = spawnSync("git", ["-C", cwd, ...args], { encoding: "utf-8", maxBuffer: 256 * 1024 * 1024 });
  if (result.error) throw new ToolError("git_unavailable", `cannot run git: ${result.error.message}`);
  return { ok: result.status === 0, status: result.status, stdout: result.stdout, stderr: result.stderr.trim() };
}

function gitOrFail(cwd: string, args: readonly string[], what: string): string {
  const result = git(cwd, args);
  if (!result.ok) throw new ToolError("checkout_unreadable", `${what} failed in ${cwd}: ${result.stderr || `git exited ${result.status}`}`);
  return result.stdout;
}

export function githubRepositoryOf(url: string): { repository: string; cloneUrl: string } | null {
  const trimmed = url.trim();
  const patterns = [
    /^git@github\.com:([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/,
    /^ssh:\/\/git@github\.com(?::22)?\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/,
    /^https:\/\/(?:[^@/]+@)?github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/,
  ];
  for (const pattern of patterns) {
    const match = pattern.exec(trimmed);
    if (match) {
      const repository = `${match[1]}/${match[2]}`;
      return { repository, cloneUrl: `https://github.com/${repository}` };
    }
  }
  return null;
}

function relativeSubmoduleUrl(url: string, origin: string): string {
  if (!url.startsWith("./") && !url.startsWith("../")) return url;
  const parsed = githubRepositoryOf(origin);
  if (!parsed) return url;
  const parts = parsed.repository.split("/");
  for (const segment of url.split("/")) {
    if (segment === "..") parts.pop();
    else if (segment !== "." && segment !== "") parts.push(segment);
  }
  return `https://github.com/${parts.join("/")}`;
}

export function readCheckout(path: string): Checkout {
  const start = resolve(path);
  if (!existsSync(start)) throw new ToolError("checkout_not_found", `${start} does not exist`);
  const top = gitOrFail(start, ["rev-parse", "--show-toplevel"], "finding the checkout root").trim();
  const origin = gitOrFail(top, ["remote", "get-url", "origin"], "reading the origin remote").trim();
  const parsed = githubRepositoryOf(origin);
  if (!parsed) throw new ToolError("checkout_not_github", `the origin remote of ${top} is ${origin}, which is not a github.com repository`);
  const ref = gitOrFail(top, ["rev-parse", "--abbrev-ref", "HEAD"], "reading the branch").trim();
  const commitSha = gitOrFail(top, ["rev-parse", "HEAD"], "reading HEAD").trim();
  return { top, repository: parsed.repository, ref, commitSha };
}

export function readSubmodules(checkout: Checkout): { submodules: Submodule[]; skipped: string[] } {
  const listed = git(checkout.top, ["config", "--blob", "HEAD:.gitmodules", "--get-regexp", "^submodule\\..*\\.(path|url)$"]);
  if (!listed.ok) {
    if (git(checkout.top, ["cat-file", "-e", "HEAD:.gitmodules"]).ok) {
      throw new ToolError("checkout_unreadable", `reading .gitmodules at HEAD failed in ${checkout.top}: ${listed.stderr}`);
    }
    return { submodules: [], skipped: [] };
  }
  const entries = new Map<string, { path?: string; url?: string }>();
  for (const line of listed.stdout.split("\n").filter(Boolean)) {
    const match = /^submodule\.(.+)\.(path|url) (.*)$/.exec(line);
    if (!match) continue;
    const entry = entries.get(match[1]) ?? {};
    entry[match[2] as "path" | "url"] = match[3];
    entries.set(match[1], entry);
  }
  const origin = gitOrFail(checkout.top, ["remote", "get-url", "origin"], "reading the origin remote").trim();
  const submodules: Submodule[] = [];
  const skipped: string[] = [];
  for (const [name, entry] of entries) {
    if (!entry.path || !entry.url) throw new ToolError("checkout_unreadable", `submodule ${name} in .gitmodules has no ${entry.path ? "url" : "path"}`);
    const path = entry.path.replace(/\/+$/, "");
    const tree = gitOrFail(checkout.top, ["ls-tree", "HEAD", "--", path], `reading the recorded commit of ${path}`).trim();
    const recorded = /^160000 commit ([0-9a-f]{40})\t/.exec(tree)?.[1];
    if (!recorded) {
      skipped.push(path);
      continue;
    }
    const inner = join(checkout.top, path);
    let worktreeCommitSha: string | null = null;
    if (existsSync(join(inner, ".git"))) {
      const head = git(inner, ["rev-parse", "HEAD"]);
      worktreeCommitSha = head.ok && SHA.test(head.stdout.trim()) ? head.stdout.trim() : null;
    }
    const url = relativeSubmoduleUrl(entry.url, origin);
    const github = githubRepositoryOf(url);
    submodules.push({
      key: path.split("/").at(-1)!,
      path,
      url: entry.url,
      repository: github?.repository ?? null,
      cloneUrl: github?.cloneUrl ?? null,
      commitSha: recorded,
      worktreeCommitSha,
    });
  }
  const seen = new Map<string, string>();
  for (const submodule of submodules) {
    const other = seen.get(submodule.key);
    if (other) throw new ToolError("duplicate_codebase_key", `submodules ${other} and ${submodule.path} share the key ${submodule.key}`);
    seen.set(submodule.key, submodule.path);
  }
  return { submodules: submodules.sort((a, b) => a.path.localeCompare(b.path)), skipped: skipped.sort() };
}

export function readAt(checkout: Checkout, commitSha: string, path: string): string | null {
  const result = git(checkout.top, ["show", "--end-of-options", `${commitSha}:${path}`]);
  return result.ok ? result.stdout : null;
}

export function listAt(checkout: Checkout, commitSha: string, directory: string): string[] {
  const result = git(checkout.top, ["ls-tree", "--name-only", "--end-of-options", commitSha, `${directory.replace(/\/+$/, "")}/`]);
  if (!result.ok) {
    if (!git(checkout.top, ["cat-file", "-e", "--end-of-options", `${commitSha}^{commit}`]).ok) {
      throw new ToolError("commit_unavailable", `the review checkout does not have commit ${commitSha}`);
    }
    return [];
  }
  return result.stdout.split("\n").filter(Boolean);
}

export function reviewPocDirectories(checkout: Checkout, commitSha: string): Map<number, string[]> {
  const found = new Map<number, string[]>();
  for (const entry of listAt(checkout, commitSha, "pocs")) {
    const match = /^pocs\/(\d+)-[^/]+$/.exec(entry);
    if (!match) continue;
    const number = Number(match[1]);
    found.set(number, [...(found.get(number) ?? []), entry]);
  }
  return found;
}

export function isIgnored(checkout: Checkout, path: string): boolean {
  return git(checkout.top, ["check-ignore", "-q", "--", path]).ok;
}

export function hasCommit(checkout: Checkout, submodule: Pick<Submodule, "path">, commitSha: string): boolean {
  const inner = join(checkout.top, submodule.path);
  return existsSync(join(inner, ".git")) && git(inner, ["cat-file", "-e", "--end-of-options", `${commitSha}^{commit}`]).ok;
}

export type SourceRead = { found: true; text: string } | { found: false };

export function readSourceAt(checkout: Checkout, submodule: Pick<Submodule, "path">, commitSha: string, file: string): SourceRead {
  const inner = join(checkout.top, submodule.path);
  if (!existsSync(join(inner, ".git"))) {
    throw new ToolError("submodule_not_checked_out", `${submodule.path} is not checked out, run: git submodule update --init ${submodule.path}`);
  }
  if (!git(inner, ["cat-file", "-e", "--end-of-options", `${commitSha}^{commit}`]).ok) {
    throw new ToolError("commit_unavailable", `${submodule.path} does not have commit ${commitSha}, run: git -C ${submodule.path} fetch`);
  }
  const shown = git(inner, ["show", "--end-of-options", `${commitSha}:${file}`]);
  return shown.ok ? { found: true, text: shown.stdout } : { found: false };
}
