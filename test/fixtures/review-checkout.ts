// A synthetic review checkout with four submodules, and a GitHub stub serving its issues.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export const REVIEW = "example/review";
export const REVIEW_TOKEN = "review-token-sentinel-7f3a";
export const TARGET_TOKEN = "target-token-sentinel-2b9c";

export const ALPHA_LIB = [
  "pub fn parse(input: &[u8]) -> Result<Frame, Error> {",
  "    let length = u32::from_le_bytes(input[0..4].try_into()?);",
  "    let body = &input[4..4 + length as usize];",
  "    Frame::decode(body)",
  "}",
].join("\n");

export const BETA_MAIN = ["fn main() {", "    let config = Config::load();", "    run(config);", "}"].join("\n");

function run(cwd: string, args: string[]): string {
  const result = spawnSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main", ...args], {
    cwd,
    encoding: "utf-8",
  });
  if (result.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
  return result.stdout.trim();
}

function write(root: string, path: string, text: string): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
}

function sourceRepo(root: string, name: string, files: Record<string, string>): string {
  const path = join(root, "sources", name);
  mkdirSync(path, { recursive: true });
  run(path, ["init", "-q"]);
  for (const [file, text] of Object.entries(files)) write(path, file, text);
  run(path, ["add", "."]);
  run(path, ["commit", "-q", "-m", "init"]);
  return path;
}

export interface ReviewCheckout {
  root: string;
  top: string;
  commits: Record<string, string>;
}

export function reviewCheckout(): ReviewCheckout {
  const root = mkdtempSync(join(tmpdir(), "secstant-poc-"));
  const sources = {
    alpha: sourceRepo(root, "alpha", { "src/lib.rs": `${ALPHA_LIB}\n`, "src/util.rs": "pub fn helper() {}\n" }),
    beta: sourceRepo(root, "beta", { "src/main.rs": `${BETA_MAIN}\n` }),
    workbook: sourceRepo(root, "workbook", { "README.md": "work programs\n" }),
    exporter: sourceRepo(root, "exporter", { "main.py": "print('x')\n" }),
  };
  const top = join(root, "review");
  mkdirSync(top);
  run(top, ["init", "-q"]);
  run(top, ["remote", "add", "origin", `git@github.com:${REVIEW}.git`]);
  const paths: Record<keyof typeof sources, string> = { alpha: "code/alpha", beta: "code/beta", workbook: "workbook", exporter: "manage/exporter" };
  for (const [name, path] of Object.entries(paths)) run(top, ["submodule", "add", "-q", sources[name as keyof typeof sources], path]);
  const urls: Record<string, string> = {
    "code/alpha": "git@github.com:example/alpha.git",
    "code/beta": "https://github.com/example/beta.git",
    workbook: "git@github.com:example/workbook.git",
    "manage/exporter": "ssh://git@github.com/example/exporter.git",
  };
  for (const [path, url] of Object.entries(urls)) run(top, ["config", "-f", ".gitmodules", `submodule.${path}.url`, url]);
  for (const path of ["notes", "manage/retired"]) {
    run(top, ["config", "-f", ".gitmodules", `submodule.${path}.path`, path]);
    run(top, ["config", "-f", ".gitmodules", `submodule.${path}.url`, `git@github.com:example/${path.split("/").at(-1)}.git`]);
  }
  write(top, "notes/README.md", "a plain directory that .gitmodules still lists\n");
  write(top, "docs/trust-boundaries.md", "# Trust boundaries\nPeers are untrusted.\n");
  write(top, "docs/impact.md", "# Impact\nA crash of every node is critical.\n");
  write(top, "pocs/3-covered/README.md", "existing PoC\n");
  write(top, ".github/ISSUE_TEMPLATE/finding.md", "<!-- version: v0.1.0 -->\n## Assets\n");
  run(top, ["add", "."]);
  run(top, ["commit", "-q", "-m", "review"]);
  const commits: Record<string, string> = {};
  for (const [name, path] of Object.entries(paths)) commits[name] = run(join(top, path), ["rev-parse", "HEAD"]);
  write(join(top, "code/beta"), "src/extra.rs", "fn extra() {}\n");
  run(join(top, "code/beta"), ["add", "."]);
  run(join(top, "code/beta"), ["commit", "-q", "-m", "local change"]);
  return { root, top, commits };
}

const fence = (title: string, lines: string) => ["```rust title=\"" + title + "\"", lines, "```"].join("\n");

export function issueBody(assets: string[] | null, fences: string[] = [], style: "list" | "line" = "list"): string {
  const listed = style === "list" ? assets?.map((path) => `- \`${path}\``) : [assets?.join(", ") ?? ""];
  return [
    "<!-- version: v0.1.0 -->",
    ...(assets === null ? [] : ["## Assets", "", ...listed!, ""]),
    "## Description",
    "",
    "The frame length is not checked.",
    "",
    ...fences,
    "",
    "## Recommendation",
    "",
    "Check the length first.",
  ].join("\n");
}

export const ISSUES = [
  { number: 1, title: "Frame length overflows", body: issueBody(["alpha/src/lib.rs"], [fence("alpha/src/lib.rs::parse()", ALPHA_LIB.split("\n").slice(0, 3).join("\n"))]) },
  {
    number: 2,
    title: "Helper misuse across crates",
    body: issueBody(["alpha/src/lib.rs", "alpha/src/util.rs", "beta/src/main.rs"], [fence("beta/src/main.rs::main()", "    let config = Config::load();")], "line"),
  },
  { number: 3, title: "Already covered", body: issueBody(["alpha/src/util.rs"]) },
  { number: 4, title: "Tie between codebases", body: issueBody(["alpha/src/lib.rs", "beta/src/main.rs"], [], "line") },
  { number: 5, title: "Unprefixed path", body: issueBody(["crates/x/src/lib.rs"]) },
  { number: 6, title: "No assets", body: issueBody(null) },
  { number: 7, title: "Quote drifted", body: issueBody(["beta/src/main.rs"], [fence("beta/src/main.rs::main()", "    let config = Config::parse();\n    // ...\n    run(config);")]) },
  { number: 8, title: "A pull request", body: "", pull_request: { url: "x" } },
  { number: 9, title: "Beta config not validated", body: issueBody(["beta/src/main.rs"], [fence("beta/src/main.rs::main()", "    let config = Config::load();\n    run(config);")]) },
  { number: 10, title: "Earlier secstant PoC", body: issueBody(["alpha/src/util.rs"]) },
];

export const CLOSED_ISSUES = [{ number: 11, title: "Frame length unchecked in decoder", body: issueBody(["alpha/src/lib.rs"]) }];

export const MARKER_COMMENT = `<!-- secstant-poc issue-10 ${"a".repeat(64)} -->\n## Verdict\n...`;

export const PRIVATE_REPOSITORIES = new Set(["example/beta"]);

function advertisement(url: URL, init: RequestInit | undefined): Response {
  const repository = /^\/([^/]+\/[^/]+)\/info\/refs$/.exec(url.pathname)?.[1];
  if (!repository) throw new Error(`Unexpected GitHub request: ${url.href}`);
  const authorized = new Headers(init?.headers).get("authorization") === `Basic ${btoa(`x-access-token:${TARGET_TOKEN}`)}`;
  if (PRIVATE_REPOSITORIES.has(repository) && !authorized) return new Response("", { status: 404 });
  const line = `${"a".repeat(40)} HEAD\n`;
  return new Response((line.length + 4).toString(16).padStart(4, "0") + line + "0000", { headers: { "content-type": "application/x-git-upload-pack-advertisement" } });
}

export interface Captured {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | null;
}

export interface GithubOptions {
  labels?: (issue: number) => string[];
  comments?: (issue: number) => string[];
  extraIssues?: () => { number: number; title: string; body: string }[];
}

export function githubAndService(serviceUrl: string, service: (url: URL, init: RequestInit | undefined) => Response | Promise<Response>, github: GithubOptions = {}) {
  const captured: Captured[] = [];
  const fetchStub = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.pathname.startsWith("/portal/v1/staff")) throw new Error(`Request to a removed staff path: ${url.href}`);
    captured.push({
      url: url.href,
      method: init?.method ?? "GET",
      headers: Object.fromEntries(new Headers(init?.headers)),
      body: typeof init?.body === "string" ? init.body : null,
    });
    if (url.origin === new URL(serviceUrl).origin) return service(url, init);
    if (url.origin === "https://github.com") return advertisement(url, init);
    if (url.origin !== "https://api.github.com") throw new Error(`Unexpected test request: ${url.href}`);
    if ((init?.method ?? "GET") !== "GET") throw new Error(`Unexpected GitHub write: ${url.href}`);
    const issues = /^\/repos\/example\/review\/issues$/.test(url.pathname);
    const state = url.searchParams.get("state");
    if (issues && (state === "open" || state === "all")) {
      const page = Number(url.searchParams.get("page") ?? "1");
      const open = [...ISSUES, ...(github.extraIssues?.() ?? [])];
      const listed = state === "all" ? [...open, ...CLOSED_ISSUES] : open;
      const items = listed.slice((page - 1) * 5, page * 5).map((issue) => ({
        ...issue,
        labels: (github.labels?.(issue.number) ?? ["kind:finding"]).map((name) => ({ name })),
        html_url: `https://github.com/${REVIEW}/issues/${issue.number}`,
      }));
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (page * 5 < listed.length) headers.link = `<https://api.github.com/repos/example/review/issues?state=${state}&per_page=100&page=${page + 1}>; rel="next"`;
      return new Response(JSON.stringify(items), { headers });
    }
    const comments = /^\/repos\/example\/review\/issues\/(\d+)\/comments$/.exec(url.pathname);
    if (comments) {
      const number = Number(comments[1]);
      const extra = (github.comments?.(number) ?? []).map((body) => ({ body }));
      return Response.json([...(number === 10 ? [{ body: MARKER_COMMENT }] : []), ...extra]);
    }
    throw new Error(`Unexpected GitHub request: ${url.href}`);
  }) as typeof fetch;
  return { fetch: fetchStub, captured };
}
