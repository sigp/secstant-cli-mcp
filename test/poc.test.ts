import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { CommandInput } from "../src/kernel/framework";
import { customerGroup } from "../src/service/commands";
import { settleDecisions, terminal } from "../src/service/poc-commands";
import { spawnSync } from "node:child_process";
import { ServiceContext } from "../src/service/context";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HttpTransport } from "../src/kernel/http";
import { errorText } from "../src/kernel/errors";
import { ServiceClient, type PocJobRequest } from "../src/service/api";
import { pocAccess, readSignIn, writeAccessFlags, writeCredentials } from "../src/service/credentials";
import { MAJORITY_QUESTION, disagreeingFindings, majorityFindings, pinCommits, gather, includeCovered, planJobs, resolveDisagreement, seedFindings, submitJobs, triageProblems, writeContext, type PocDeps } from "../src/service/poc";
import { githubRepositoryOf } from "../src/service/review-repo";
import { issueReferences, mapIssue, parseIssueBody, scanCandidate } from "../src/service/poc-sources";
import { fetchJobFiles } from "../src/service/poc";
import { workLock } from "../src/service/work-files";
import { createHash } from "node:crypto";
import { emptyFinding, readTriage, writeTriage, type TriageFile, type TriageFinding } from "../src/service/poc-triage";
import { ALPHA_LIB, CLOSED_ISSUES, ISSUES, PRIVATE_REPOSITORIES, REVIEW_TOKEN, TARGET_TOKEN, githubAndService, issueBody, reviewCheckout, type GithubOptions, type ReviewCheckout } from "./fixtures/review-checkout";
import languageResults from "./fixtures/poc-language-results.json";

const SERVICE = "https://service.invalid";
const configHome = mkdtempSync(join(tmpdir(), "secstant-poc-config-"));
const previous = { config: process.env.XDG_CONFIG_HOME, store: process.env.SECSTANT_CREDENTIALS_STORE, review: process.env.SECSTANT_REVIEW_GITHUB_TOKEN };
let fixture: ReviewCheckout;

beforeAll(() => {
  process.env.XDG_CONFIG_HOME = configHome;
  process.env.SECSTANT_CREDENTIALS_STORE = "file";
  process.env.SECSTANT_REVIEW_GITHUB_TOKEN = REVIEW_TOKEN;
  fixture = reviewCheckout();
});

afterAll(() => {
  for (const [name, value] of [["XDG_CONFIG_HOME", previous.config], ["SECSTANT_CREDENTIALS_STORE", previous.store], ["SECSTANT_REVIEW_GITHUB_TOKEN", previous.review]] as const) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  rmSync(configHome, { recursive: true, force: true });
  rmSync(fixture.root, { recursive: true, force: true });
});

const REFUSALS: Record<number, string> = { 400: "invalid_request", 404: "not_found", 409: "idempotency_conflict", 413: "payload_too_large", 503: "portal_unavailable" };

function harness(github: GithubOptions = {}, refuse: number | null = null) {
  const control: { refuse: number | null; refuseCodebase: string | null; jobId: string | null } = { refuse, refuseCodebase: null, jobId: null };
  const posted: { body: PocJobRequest; key: string | null }[] = [];
  let next = 1;
  const stub = githubAndService(
    SERVICE,
    async (url, init) => {
      if (url.pathname === "/portal/v1/poc/jobs" && init?.method === "POST") {
        const key = new Headers(init.headers).get("Idempotency-Key");
        const body = JSON.parse(String(init.body)) as PocJobRequest;
        posted.push({ body, key });
        if (control.refuse !== null && (control.refuseCodebase === null || control.refuseCodebase === body.target.label)) return Response.json({ error: { code: REFUSALS[control.refuse], message: "refused" } }, { status: control.refuse });
        return Response.json({ id: control.jobId ?? `poc_${next++}`, status: "pending", finding_count: body.findings.length, instances: 1, replayed: false }, { status: 202 });
      }
      if (url.pathname === "/portal/v1/poc/jobs/poc_old") {
        return Response.json({
          id: "poc_old",
          status: "running",
          format: "rust-patch-v1",
          target: { label: "alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: "a".repeat(40) },
          model: null,
          created_date: "2026-12-18T02:10:00Z",
          completed_date: null,
          estimated_completion_seconds: null,
          instances: 1,
          created_by: { user_id: "usr_7", email: "person@example.com" },
          counts: { pending: 1 },
          cost_usd: null,
          error: null,
          findings: [],
        });
      }
      throw new Error(`Unexpected service request: ${url.href}`);
    },
    github,
  );
  const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
  const deps: PocDeps = { fetch: stub.fetch, service: async () => client };
  return { deps, client, posted, captured: stub.captured, control };
}

function rate(finding: TriageFinding, overrides: Partial<TriageFinding> = {}): void {
  Object.assign(finding, {
    validity: "valid",
    impact: "high",
    likelihood: "medium",
    severity: "high",
    rating_source: "labels",
    entry_point: "P2P peers",
    trust_boundary: "untrusted",
    trust_boundary_source: "threat_model",
    user_answer: null,
    rationale: "Reachable from any peer.",
    impact_rationale: "Crashes the node.",
    likelihood_rationale: "Needs one message.",
    requirements: ["Default configuration"],
    label_rating: { impact: "high", likelihood: "medium", severity: "high" },
    ...overrides,
  });
}

async function newBatch(deps: PocDeps, dir: string): Promise<string> {
  const report = await writeContext(
    { checkout: fixture.top, codebases: [], withScanGuidance: false, dir, confirm: { reviewRepo: true, codebases: true, threatModel: true } },
    deps,
  );
  return report.triage_path;
}

describe("rewriting the batch", () => {
  test("poc context run again on the same batch keeps the chosen issue template", async () => {
    const { deps } = harness();
    const dir = join(fixture.root, "template-kept");
    const triagePath = await newBatch(deps, dir);
    const triage = readTriage(triagePath);
    triage.review_repo.issue_template = { path: ".github/ISSUE_TEMPLATE/finding.md", sha256: "c".repeat(64) };
    writeTriage(triagePath, triage);
    await newBatch(deps, dir);
    expect(readTriage(triagePath).review_repo.issue_template).toEqual({ path: ".github/ISSUE_TEMPLATE/finding.md", sha256: "c".repeat(64) });
  });
});

describe("issue bodies and codebase mapping", () => {
  test("a body yields its paths and one reference per titled fence, with the codebase key stripped", () => {
    const body = ISSUES[1].body;
    const parsed = parseIssueBody(body);
    expect(parsed.assets).toEqual(["alpha/src/lib.rs", "alpha/src/util.rs", "beta/src/main.rs"]);
    expect(parsed.fences).toEqual([{ path: "beta/src/main.rs", symbol: "main()", snippet: "    let config = Config::load();" }]);
    const references = issueReferences(parsed, "alpha", ["alpha", "beta"], false);
    expect(references).toEqual([
      { file: "src/main.rs", symbol: "main()", line: null, snippet: "    let config = Config::load();", in_target: false },
      { file: "src/lib.rs", symbol: null, line: null, snippet: null, in_target: true },
      { file: "src/util.rs", symbol: null, line: null, snippet: null, in_target: true },
    ]);
    expect(references.filter((reference) => reference.snippet !== null)).toHaveLength(parsed.fences.length);
  });

  test("one key maps directly and two keys take the key with more Assets paths", () => {
    expect(mapIssue(parseIssueBody(ISSUES[0].body), ["alpha", "beta"])).toMatchObject({ codebase: "alpha", codebaseSource: "assets", questions: [] });
    expect(mapIssue(parseIssueBody(ISSUES[1].body), ["alpha", "beta"])).toMatchObject({ codebase: "alpha", codebaseSource: "assets_majority", questions: [] });
  });

  test("a tie, an unknown key or a missing Assets section opens a question", () => {
    const codes = (body: string) => mapIssue(parseIssueBody(body), ["alpha", "beta"]).questions.map((question) => question.code);
    expect(codes(ISSUES[3].body)).toEqual(["tie"]);
    expect(codes(ISSUES[4].body)).toEqual(["unknown_key"]);
    expect(codes(ISSUES[5].body)).toEqual(["no_assets"]);
    expect(codes(issueBody(["alpha/src/lib.rs", "gamma/src/lib.rs"]))).toEqual(["unknown_key"]);
  });

  test("submodule URLs become https clone URLs", () => {
    expect(githubRepositoryOf("git@github.com:owner/repo.git")).toEqual({ repository: "owner/repo", cloneUrl: "https://github.com/owner/repo" });
    expect(githubRepositoryOf("ssh://git@github.com/owner/repo.git")?.cloneUrl).toBe("https://github.com/owner/repo");
    expect(githubRepositoryOf("https://github.com/owner/repo.git")?.cloneUrl).toBe("https://github.com/owner/repo");
    expect(githubRepositoryOf("https://gitlab.com/owner/repo.git")).toBeNull();
  });
});

const SCAN = {
  scan_id: "scan_1",
  status: "completed",
  organisation: { id: "org_1", name: "Example" },
  repository: { name: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: "0".repeat(40) },
  guidance: null,
  findings: [
    {
      finding_id: "fnd_48213",
      canonical_id: "F-009",
      title: "Length overflow panics decoding",
      severity: "high",
      confidence: "high",
      root_cause: "The length is unchecked.",
      impact: "A peer crashes the node.",
      attack_scenario: "Send a long frame.",
      recommendation: "Check the length.",
      code_references: [{ file: "src/lib.rs", line: 2, snippet: "let length = decode_length(input);" }],
      affected_functions: ["parse", "decode_length"],
      vuln_classes: ["integer-overflow"],
      entry_path: null,
      entry_trust: null,
      enabling_flags: null,
      fork_gate: null,
    },
  ],
};

describe("scan findings", () => {
  test("a scan finding becomes a candidate with its key, four headings, null symbols and its affected functions", () => {
    const candidate = scanCandidate(SCAN, SCAN.findings[0]);
    expect(candidate.findingKey).toBe("scan-48213");
    expect(candidate.source).toEqual({ kind: "scan_finding", scan_id: "scan_1", finding_id: "fnd_48213", canonical_id: "F-009" });
    expect(candidate.body).toBe("## Root cause\nThe length is unchecked.\n\n## Impact\nA peer crashes the node.\n\n## Attack scenario\nSend a long frame.\n\n## Recommendation\nCheck the length.");
    expect(candidate.codeReferences).toEqual([{ file: "src/lib.rs", symbol: null, line: 2, snippet: "let length = decode_length(input);", in_target: true }]);
    expect(candidate.details).toEqual({ confidence: "high", vuln_classes: ["integer-overflow"], affected_functions: ["parse", "decode_length"], entry_path: null, entry_trust: null, enabling_flags: null, fork_gate: null });
  });
});

describe("scan input", () => {
  test("poc context records a scan of a codebase and its findings join the candidates", async () => {
    const stub = githubAndService(SERVICE, (url) => {
      if (url.pathname === "/portal/v1/poc/scans/scan_1/findings") return Response.json(SCAN);
      if (url.pathname === "/portal/v1/poc/scans/scan_missing/findings") return Response.json({ error: { code: "scan_not_found", message: "no scan" } }, { status: 404 });
      throw new Error(`Unexpected service request: ${url.href}`);
    });
    const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
    const deps: PocDeps = { fetch: stub.fetch, service: async () => client };
    const confirm = { reviewRepo: true, codebases: true, threatModel: true };
    const report = await writeContext({ checkout: fixture.top, codebases: [], scanId: "scan_1", withScanGuidance: false, dir: join(fixture.root, "scan"), confirm }, deps);
    expect(report.scan).toEqual({ scan_id: "scan_1", repository: "example/alpha", commit_sha: "0".repeat(40), codebase: "alpha", commit_differs: true, guidance_present: false });
    const gathered = await gather(report.triage_path, deps, { includeCovered: false });
    const scanned = gathered.candidates.find((candidate) => candidate.finding_key === "scan-48213")!;
    expect(scanned).toMatchObject({ codebase: "alpha", source: { kind: "scan_finding", scan_id: "scan_1" }, title: "Length overflow panics decoding" });
    seedFindings(gathered);
    const seeded = gathered.triage.findings.find((finding) => finding.finding_key === "scan-48213")!;
    expect(seeded.label_rating).toBeNull();
    await expect(
      writeContext({ checkout: fixture.top, codebases: [], scanId: "scan_missing", withScanGuidance: false, dir: join(fixture.root, "scan-missing"), confirm }, deps),
    ).rejects.toThrow("no scan");
  });
  test("a selected scan finding on a file an issue lists in Assets blocks start until each overlap has a decision", async () => {
    const stub = githubAndService(SERVICE, (url) => {
      if (url.pathname === "/portal/v1/poc/scans/scan_1/findings") return Response.json(SCAN);
      throw new Error(`Unexpected service request: ${url.href}`);
    });
    const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
    const deps: PocDeps = { fetch: stub.fetch, service: async () => client };
    const report = await writeContext(
      { checkout: fixture.top, codebases: [], scanId: "scan_1", withScanGuidance: false, dir: join(fixture.root, "scan-overlap"), confirm: { reviewRepo: true, codebases: true, threatModel: true } },
      deps,
    );
    const gathered = await gather(report.triage_path, deps, { includeCovered: false });
    seedFindings(gathered);
    gathered.triage.selection = { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true };
    for (const finding of gathered.triage.findings) {
      if (finding.existing_poc.length > 0) continue;
      const scanned = finding.source.kind === "scan_finding";
      rate(finding, scanned ? { label_rating: null, rating_source: "triage" } : {});
      finding.selected = scanned;
      finding.open_questions = [];
    }
    writeTriage(report.triage_path, gathered.triage);
    const blocked = triageProblems(await gather(report.triage_path, deps, { includeCovered: false }), { minSeverity: "medium" }).blocking;
    expect(blocked.filter((problem) => problem.startsWith("scan-48213:"))).toEqual(
      [1, 2, 4, 11].map((number) => {
        const title = [...ISSUES, ...CLOSED_ISSUES].find((issue) => issue.number === number)!.title;
        return `scan-48213: issue #${number} "${title}" overlaps it on src/lib.rs and the triage file records no decision for it`;
      }),
    );
    const triage = readTriage(report.triage_path);
    triage.findings.find((finding) => finding.finding_key === "scan-48213")!.overlaps = [1, 2, 4, 11].map((issue) => ({ issue, decision: "new_issue" }));
    writeTriage(report.triage_path, triage);
    const decided = triageProblems(await gather(report.triage_path, deps, { includeCovered: false }), { minSeverity: "medium" }).blocking;
    expect(decided.filter((problem) => problem.startsWith("scan-48213:"))).toEqual([]);
  });
});

describe("poc fetch", () => {
  function fetchHarness(files: { name: string; text: string; sha256?: string; bytes?: number }[], key = "issue-1") {
    const stub = githubAndService(SERVICE, (url) => {
      if (url.pathname === "/portal/v1/poc/jobs/poc_1") {
        return Response.json({ id: "poc_1", status: "completed", findings: [{ finding_key: key, status: "confirmed", files: files.map((file) => file.name) }] });
      }
      if (url.pathname === `/portal/v1/poc/jobs/poc_1/findings/${encodeURIComponent(key)}`) {
        return Response.json({
          finding_key: key,
          status: "confirmed",
          files: files.map((file) => ({
            name: file.name,
            text: file.text,
            sha256: file.sha256 ?? createHash("sha256").update(file.text).digest("hex"),
            bytes: file.bytes ?? Buffer.byteLength(file.text),
          })),
        });
      }
      throw new Error(`Unexpected service request: ${url.href}`);
    });
    return new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
  }

  test("writes verified files under pocs/<finding key>", async () => {
    const dir = mkdtempSync(join(tmpdir(), "secstant-fetch-"));
    const { findings } = await fetchJobFiles(fetchHarness([{ name: "test.patch", text: "diff --git a/x b/x\n" }, { name: "config", text: "PACKAGE=x\n" }]), "poc_1", dir);
    expect(findings[0].files).toEqual(["test.patch", "config"]);
    expect(readFileSync(join(dir, "pocs", "issue-1", "test.patch"), "utf-8")).toBe("diff --git a/x b/x\n");
    rmSync(dir, { recursive: true, force: true });
  });

  test("passes environment_note through in JSON and text when present, and keeps both unchanged without it", async () => {
    const note = "npm installed without the frozen lock in root ., because package-lock.json is out of date with package.json. Not pinned by the lock: is-number@7.0.0";
    const dir = mkdtempSync(join(tmpdir(), "secstant-fetch-note-"));
    const run = async (environmentNote: string | undefined, json: boolean) => {
      const text = "diff --git a/x b/x\n";
      const job = { id: "poc_1", status: "completed", findings: [{ finding_key: "issue-1", status: "confirmed", files: ["test.patch"] }] };
      const result = {
        finding_key: "issue-1",
        status: "confirmed",
        ...(environmentNote === undefined ? {} : { poc: { environment_note: environmentNote } }),
        files: [{ name: "test.patch", text, sha256: createHash("sha256").update(text).digest("hex"), bytes: Buffer.byteLength(text) }],
      };
      const stub = githubAndService(SERVICE, (url) => {
        if (url.pathname === "/portal/v1/poc/jobs/poc_1") return Response.json(job);
        if (url.pathname === "/portal/v1/poc/jobs/poc_1/findings/issue-1") return Response.json(result);
        throw new Error(`Unexpected service request: ${url.href}`);
      });
      const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
      const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(stub.fetch, { preconnect: fetch.preconnect }));
      const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(client);
      try {
        const input = new CommandInput(["poc_1"], { dir, ...(json ? { json: true } : {}) });
        const context = new ServiceContext(input);
        const printed: unknown[] = [];
        if (json) spyOn(context, "printJson").mockImplementation((value) => void printed.push(value));
        else spyOn(context, "print").mockImplementation((value: string) => void printed.push(value));
        await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc fetch")!.run(context, input);
        return printed[0];
      } finally {
        service.mockRestore();
        network.mockRestore();
      }
    };
    try {
      const textWithout = (await run(undefined, false)) as string;
      const textWith = (await run(note, false)) as string;
      expect(textWithout).not.toContain("Environment note:");
      expect(textWith).toContain(`Environment note: ${note}`);
      expect(textWith.replace(`\nEnvironment note: ${note}`, "")).toBe(textWithout);
      const jsonWithout = (await run(undefined, true)) as { findings: Record<string, unknown>[] };
      const jsonWith = (await run(note, true)) as { findings: Record<string, unknown>[] };
      expect(jsonWithout.findings[0].environment_note).toBeUndefined();
      expect(jsonWith.findings[0].environment_note).toBe(note);
      expect({ ...jsonWith, findings: jsonWith.findings.map(({ environment_note: _note, ...rest }) => rest) }).toEqual(jsonWithout);
      const mention = "Not pinned by the lock: @types/node@22.0.0";
      expect(await run(mention, false)).toContain(`Environment note: ${mention}`);
      expect(((await run(mention, true)) as { findings: Record<string, unknown>[] }).findings[0].environment_note).toBe(mention);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the shared environment note example prints exactly in poc fetch text", async () => {
    const example = languageResults.environment_note_example;
    const dir = mkdtempSync(join(tmpdir(), "secstant-fetch-shared-note-"));
    const text = "diff --git a/x b/x\n";
    const job = { id: "poc_1", status: "completed", findings: [{ finding_key: "issue-7", status: "confirmed", files: ["test.patch"] }] };
    const result = {
      finding_key: "issue-7",
      status: "confirmed",
      poc: example,
      files: [{ name: "test.patch", text, sha256: createHash("sha256").update(text).digest("hex"), bytes: Buffer.byteLength(text) }],
    };
    const stub = githubAndService(SERVICE, (url) => {
      if (url.pathname === "/portal/v1/poc/jobs/poc_1") return Response.json(job);
      if (url.pathname === "/portal/v1/poc/jobs/poc_1/findings/issue-7") return Response.json(result);
      throw new Error(`Unexpected service request: ${url.href}`);
    });
    const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(stub.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(client);
    try {
      const input = new CommandInput(["poc_1"], { dir });
      const context = new ServiceContext(input);
      const printed: string[] = [];
      spyOn(context, "print").mockImplementation((value: string) => void printed.push(value));
      await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc fetch")!.run(context, input);
      expect(printed[0].split("\n")).toContain(`Environment note: ${example.environment_note}`);
    } finally {
      service.mockRestore();
      network.mockRestore();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("poc fetch removes control characters from environment_note and omits a note that is empty after cleaning", async () => {
    const dir = mkdtempSync(join(tmpdir(), "secstant-fetch-control-"));
    const dirty = "npm installed\u001b[31m without\u0007 the frozen lock";
    const cleaned = "npm installed[31m without the frozen lock";
    const run = async (environmentNote: string, json: boolean) => {
      const text = "diff --git a/x b/x\n";
      const job = { id: "poc_1", status: "completed", findings: [{ finding_key: "issue-1", status: "confirmed", files: ["test.patch"] }] };
      const result = {
        finding_key: "issue-1",
        status: "confirmed",
        poc: { environment_note: environmentNote },
        files: [{ name: "test.patch", text, sha256: createHash("sha256").update(text).digest("hex"), bytes: Buffer.byteLength(text) }],
      };
      const stub = githubAndService(SERVICE, (url) => {
        if (url.pathname === "/portal/v1/poc/jobs/poc_1") return Response.json(job);
        if (url.pathname === "/portal/v1/poc/jobs/poc_1/findings/issue-1") return Response.json(result);
        throw new Error(`Unexpected service request: ${url.href}`);
      });
      const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
      const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(stub.fetch, { preconnect: fetch.preconnect }));
      const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(client);
      try {
        const input = new CommandInput(["poc_1"], { dir, ...(json ? { json: true } : {}) });
        const context = new ServiceContext(input);
        const printed: unknown[] = [];
        if (json) spyOn(context, "printJson").mockImplementation((value) => void printed.push(value));
        else spyOn(context, "print").mockImplementation((value: string) => void printed.push(value));
        await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc fetch")!.run(context, input);
        return printed[0];
      } finally {
        service.mockRestore();
        network.mockRestore();
      }
    };
    try {
      const text = (await run(dirty, false)) as string;
      expect(text.split("\n")).toContain(`Environment note: ${cleaned}`);
      expect(text).not.toContain("\u001b");
      expect(text).not.toContain("\u0007");
      const json = (await run(dirty, true)) as { findings: Record<string, unknown>[] };
      expect(json.findings[0].environment_note).toBe(cleaned);
      const emptyText = (await run("\u0000\u0007\u001b\u007f\u0085\u009f", false)) as string;
      expect(emptyText).not.toContain("Environment note:");
      const emptyJson = (await run("\u0000\u0007\u001b\u007f\u0085\u009f", true)) as { findings: Record<string, unknown>[] };
      expect(emptyJson.findings[0].environment_note).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses a file name outside the PoC set, a bad finding key and a hash mismatch", async () => {
    const dir = mkdtempSync(join(tmpdir(), "secstant-fetch-"));
    await expect(fetchJobFiles(fetchHarness([{ name: "../escape", text: "x" }]), "poc_1", dir)).rejects.toThrow("not a PoC file name");
    await expect(fetchJobFiles(fetchHarness([{ name: "config", text: "x" }], "../up"), "poc_1", dir)).rejects.toThrow("not a valid key");
    await expect(fetchJobFiles(fetchHarness([{ name: "config", text: "x", sha256: "0".repeat(64) }]), "poc_1", dir)).rejects.toThrow("does not match");
    expect(existsSync(join(dir, "pocs"))).toBe(false);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("poc context", () => {
  test("lists the four submodules recorded at HEAD, skips .gitmodules entries with no recorded commit, preselects the two named by Assets paths and reports a differing checkout", async () => {
    const { deps } = harness();
    const dir = join(fixture.root, "context-batch");
    const report = await writeContext(
      { checkout: join(fixture.top, "docs"), codebases: [], withScanGuidance: false, dir, confirm: { reviewRepo: false, codebases: false, threatModel: false } },
      deps,
    );
    expect(report.codebases.map((entry) => entry.key).sort()).toEqual(["alpha", "beta", "exporter", "workbook"]);
    expect(report.skipped_submodules).toEqual(["manage/retired", "notes"]);
    expect(report.codebases.filter((entry) => entry.preselected).map((entry) => entry.key).sort()).toEqual(["alpha", "beta"]);
    expect(report.selected_codebases.sort()).toEqual(["alpha", "beta"]);
    const alpha = report.codebases.find((entry) => entry.key === "alpha")!;
    expect(alpha.clone_url).toBe("https://github.com/example/alpha");
    expect(alpha.commit_sha).toBe(fixture.commits.alpha);
    expect(alpha.worktree_differs).toBe(false);
    const beta = report.codebases.find((entry) => entry.key === "beta")!;
    expect(beta.commit_sha).toBe(fixture.commits.beta);
    expect(beta.worktree_differs).toBe(true);
    expect(beta.worktree_commit_sha).not.toBe(fixture.commits.beta);
    expect(report.codebases.find((entry) => entry.key === "exporter")!.clone_url).toBe("https://github.com/example/exporter");
    expect(report.missing_documents).toEqual(["testing-configuration.md"]);
    expect(report.issue_templates).toEqual(["finding.md"]);
    expect(report.work_dir_ignored).toBe(false);
    const triage = readTriage(report.triage_path);
    expect(triage.review_repo.repository).toBe("example/review");
    expect(triage.codebases.every((entry) => entry.confirmed_by_user === false)).toBe(true);
    expect(triage.threat_model.documents.map((document) => document.name)).toEqual(["trust-boundaries.md", "impact.md"]);
    expect(existsSync(join(dir, "threat-model", "impact.md"))).toBe(true);
  });
});

describe("poc start", () => {
  async function prepared(dir: string, includeCovered = false) {
    const tools = harness();
    const triagePath = await newBatch(tools.deps, dir);
    const gathered = await gather(triagePath, tools.deps, { includeCovered });
    seedFindings(gathered);
    return { ...tools, triagePath, gathered };
  }

  function ready(triage: TriageFile, selectedKeys: string[]): void {
    triage.selection = { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true };
    for (const finding of triage.findings) {
      if (finding.existing_poc.length > 0) continue;
      rate(finding);
      finding.selected = selectedKeys.includes(finding.finding_key);
      finding.open_questions = finding.selected ? finding.open_questions.filter((question) => !String(question).startsWith(MAJORITY_QUESTION)) : [];
    }
  }

  test("seeding skips pull requests, unselects covered issues and records the questions", async () => {
    const { gathered } = await prepared(join(fixture.root, "seed"));
    const keys = gathered.triage.findings.map((finding) => finding.finding_key);
    expect(keys).not.toContain("issue-8");
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    expect(byKey.get("issue-3")!.existing_poc).toEqual([{ kind: "review_repo", path: "pocs/3-covered" }]);
    expect(byKey.get("issue-3")!.selected).toBe(false);
    expect(byKey.get("issue-10")!.existing_poc).toEqual([{ kind: "secstant_comment" }]);
    expect(byKey.get("issue-10")!.selected).toBe(false);
    expect(byKey.get("issue-1")).toMatchObject({ codebase: "alpha", codebase_source: "assets", quotes_match_commit: true, selected: true });
    expect(byKey.get("issue-2")).toMatchObject({ codebase: "alpha", codebase_source: "assets_majority", quotes_match_commit: true });
    expect(byKey.get("issue-7")!.quotes_match_commit).toBe(false);
    expect(byKey.get("issue-7")!.open_questions).toHaveLength(1);
    for (const key of ["issue-4", "issue-5", "issue-6"]) {
      expect(byKey.get(key)!.codebase).toBeNull();
      expect(byKey.get(key)!.open_questions.length).toBeGreaterThan(0);
    }
    const covered = await gather(join(fixture.root, "seed", "triage.json"), harness().deps, { includeCovered: true });
    expect(covered.candidates.find((candidate) => candidate.finding_key === "issue-3")!.excluded).toBe(false);
    expect(gathered.candidates.find((candidate) => candidate.finding_key === "issue-3")!.excluded).toBe(true);
  });

  test("a batch across two codebases submits one request per codebase, with no review-repo token", async () => {
    const { triagePath, gathered, deps, client, posted, captured } = await prepared(join(fixture.root, "two"));
    ready(gathered.triage, ["issue-1", "issue-2", "issue-9"]);
    writeTriage(triagePath, gathered.triage);
    const checked = await gather(triagePath, deps, { includeCovered: false });
    expect(triageProblems(checked, { minSeverity: "medium" })).toEqual({ blocking: [], selection: [] });
    const planned = await planJobs(triagePath, checked, { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: deps.fetch });
    const results = await submitJobs(triagePath, planned, client);
    expect(results.map((result) => result.codebase).sort()).toEqual(["alpha", "beta"]);
    expect(posted).toHaveLength(2);
    const alpha = posted.find((entry) => entry.body.target.label === "alpha")!.body;
    const beta = posted.find((entry) => entry.body.target.label === "beta")!.body;
    expect(alpha.target).toEqual({ label: "alpha", repository: { clone_url: "https://github.com/example/alpha" }, commit_sha: fixture.commits.alpha, access: { token: null } });
    expect(beta.target).toEqual({ label: "beta", repository: { clone_url: "https://github.com/example/beta" }, commit_sha: fixture.commits.beta, access: { token: TARGET_TOKEN } });
    expect(alpha.findings.map((finding) => finding.finding_key)).toEqual(["issue-1", "issue-2"]);
    expect(beta.findings.map((finding) => finding.finding_key)).toEqual(["issue-9"]);
    expect(alpha.findings[0].body).toBe(ISSUES[0].body);
    expect(alpha.findings[0].source).toEqual({ kind: "issue", repository: "example/review", number: 1 });
    expect(alpha.findings[0].code_references).toEqual([
      { file: "src/lib.rs", symbol: "parse()", line: null, snippet: ALPHA_LIB.split("\n").slice(0, 3).join("\n"), in_target: true },
    ]);
    expect(alpha.findings[1].code_references.find((reference) => reference.file === "src/main.rs")!.in_target).toBe(false);
    expect(alpha.threat_model.source).toEqual({ repository: "example/review", commit_sha: gathered.triage.review_repo.commit_sha });
    expect(alpha.triage).toEqual({ origin: "client", min_severity: "medium" });
    expect(alpha.findings[0].triage.severity).toBe("high");
    expect(posted.every((entry) => entry.key !== null)).toBe(true);
    const toService = captured.filter((request) => request.url.startsWith(SERVICE));
    expect(toService).toHaveLength(2);
    for (const request of toService) {
      expect(JSON.stringify(request)).not.toContain(REVIEW_TOKEN);
    }
    expect(captured.filter((request) => !request.url.startsWith("https://api.github.com")).every((request) => !JSON.stringify(request).includes(REVIEW_TOKEN))).toBe(true);
    expect(captured.filter((request) => request.url.startsWith("https://api.github.com")).every((request) => request.headers.authorization === `Bearer ${REVIEW_TOKEN}`)).toBe(true);
    const stored = readTriage(triagePath).jobs;
    expect(stored.map((job) => job.poc_job_id).sort()).toEqual(["poc_1", "poc_2"]);
    expect(new Set(stored.map((job) => job.idempotency_key)).size).toBe(2);

    const again = await planJobs(triagePath, await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium", targetToken: null, fetch: deps.fetch });
    const rerun = await submitJobs(triagePath, again, client);
    expect(rerun.every((result) => !result.submitted)).toBe(true);
    expect(posted).toHaveLength(2);
  });

  test("refuses unrated candidates, open questions, undecided overlaps and a finding with no target reference", async () => {
    const { triagePath, gathered, deps } = await prepared(join(fixture.root, "refuse"));
    ready(gathered.triage, ["issue-1"]);
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    byKey.get("issue-2")!.validity = null;
    byKey.get("issue-7")!.open_questions = ["the quote differs"];
    byKey.get("issue-9")!.overlaps = [{ issue: 1, decision: null }, { issue: 2, decision: "proceed" }];
    byKey.get("issue-1")!.overlaps = [{ issue: 4, decision: "attach" }, { issue: 5, decision: "attach" }];
    byKey.get("issue-2")!.overlaps = [{ issue: 4, decision: "drop" }];
    byKey.get("issue-2")!.selected = true;
    byKey.get("issue-10")!.overlaps = [{ issue: 4, decision: "new_issue" }];
    Object.assign(byKey.get("issue-6")!, { selected: true, codebase: "alpha", codebase_source: "user", open_questions: [] });
    Object.assign(byKey.get("issue-7")!, { quotes_match_commit: true });
    writeTriage(triagePath, gathered.triage);
    const { blocking } = triageProblems(await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium" });
    expect(blocking).toContain("issue-2: validity is not one of valid, partially_valid, invalid");
    expect(blocking).toContain("issue-7: 1 open question");
    expect(blocking).toContain("issue-9: 2 undecided overlaps");
    expect(blocking).toContain("issue-1: more than one overlap is attach");
    expect(blocking).toContain("issue-2: an overlap decision is drop but the finding is selected");
    expect(blocking.some((problem) => problem.startsWith("issue-10:"))).toBe(false);
    expect(blocking.some((problem) => problem.startsWith("issue-6: no_target_reference"))).toBe(true);
    expect(blocking).toContain("issue-7: a fence quotes code absent at the pinned commit but quotes_match_commit is true");
  });

  test("a candidate missing from the triage file blocks start, an excluded covered issue does not", async () => {
    const { triagePath, gathered, deps } = await prepared(join(fixture.root, "missing"));
    ready(gathered.triage, ["issue-1"]);
    gathered.triage.findings = gathered.triage.findings.filter((finding) => finding.finding_key !== "issue-9" && finding.finding_key !== "issue-3");
    writeTriage(triagePath, gathered.triage);
    const { blocking } = triageProblems(await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium" });
    expect(blocking).toEqual(["issue-9: not triaged"]);
  });

  test("a tie, an unknown key and no Assets section block start until the user names the codebase", async () => {
    const { triagePath, gathered, deps } = await prepared(join(fixture.root, "questions"));
    ready(gathered.triage, ["issue-4", "issue-5", "issue-6"]);
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    for (const key of ["issue-4", "issue-5", "issue-6"]) Object.assign(byKey.get(key)!, { codebase: "alpha", codebase_source: "assets", open_questions: [] });
    writeTriage(triagePath, gathered.triage);
    let { blocking } = triageProblems(await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium" });
    expect(blocking.some((problem) => problem.startsWith("issue-4:") && problem.includes("codebase_source must be user"))).toBe(true);
    expect(blocking.some((problem) => problem.startsWith("issue-5:") && problem.includes("codebase_source must be user"))).toBe(true);
    expect(blocking.some((problem) => problem.startsWith("issue-6:") && problem.includes("codebase_source must be user"))).toBe(true);
    byKey.get("issue-6")!.selected = false;
    for (const key of ["issue-4", "issue-5"]) byKey.get(key)!.codebase_source = "user";
    writeTriage(triagePath, gathered.triage);
    const checked = await gather(triagePath, deps, { includeCovered: false });
    ({ blocking } = triageProblems(checked, { minSeverity: "medium" }));
    expect(blocking).toEqual([]);
    const [job] = await planJobs(triagePath, checked, { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: deps.fetch });
    expect(job.request.findings.find((finding) => finding.finding_key === "issue-5")!.code_references).toEqual([
      { file: "crates/x/src/lib.rs", symbol: null, line: null, snippet: null, in_target: true },
    ]);
    expect(job.request.target.access.token).toBeNull();
    PRIVATE_REPOSITORIES.add("example/alpha");
    await expect(planJobs(triagePath, checked, { minSeverity: "medium", targetToken: null, fetch: deps.fetch })).rejects.toThrow("is not public");
    PRIVATE_REPOSITORIES.delete("example/alpha");
  });

  test("regenerate is true exactly when a selected finding has an existing PoC", async () => {
    const { triagePath, gathered, deps } = await prepared(join(fixture.root, "covered"));
    ready(gathered.triage, ["issue-1"]);
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    const covered = byKey.get("issue-3")!;
    rate(covered);
    covered.selected = true;
    byKey.get("issue-1")!.regenerate = true;
    writeTriage(triagePath, gathered.triage);
    expect(triageProblems(await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium" }).blocking).toEqual([
      "issue-1: regenerate is true but the finding has no existing PoC",
      "issue-3: regenerate must be true, as the finding has an existing PoC and selected is true",
    ]);
    byKey.get("issue-1")!.regenerate = false;
    covered.regenerate = true;
    writeTriage(triagePath, gathered.triage);
    const regenerated = await gather(triagePath, deps, { includeCovered: false });
    expect(triageProblems(regenerated, { minSeverity: "medium" }).blocking).toEqual([]);
    expect((await planJobs(triagePath, regenerated, { minSeverity: "medium", targetToken: null, fetch: deps.fetch }))[0].request.findings.map((finding) => finding.finding_key)).toEqual(["issue-1", "issue-3"]);
  });

  test("--include-covered selects every covered finding rated at or above the threshold", async () => {
    const { triagePath, gathered, deps } = await prepared(join(fixture.root, "include-covered"));
    ready(gathered.triage, ["issue-1"]);
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    rate(byKey.get("issue-3")!, { severity: "high" });
    rate(byKey.get("issue-10")!, { severity: "low", label_rating: { impact: "high", likelihood: "medium", severity: "low" } });
    writeTriage(triagePath, gathered.triage);
    const included = await gather(triagePath, deps, { includeCovered: true });
    expect(includeCovered(included, "medium")).toEqual(["issue-3"]);
    expect(included.triage.findings.find((finding) => finding.finding_key === "issue-3")).toMatchObject({ selected: true, regenerate: true });
    expect(included.triage.findings.find((finding) => finding.finding_key === "issue-10")).toMatchObject({ selected: false, regenerate: false });
    expect(triageProblems(included, { minSeverity: "medium" }).blocking).toEqual([]);
    const unrated = await prepared(join(fixture.root, "include-covered-unrated"));
    ready(unrated.gathered.triage, ["issue-1"]);
    writeTriage(unrated.triagePath, unrated.gathered.triage);
    const pending = await gather(unrated.triagePath, unrated.deps, { includeCovered: true });
    expect(includeCovered(pending, "medium")).toEqual([]);
    expect(triageProblems(pending, { minSeverity: "medium" }).blocking).toContain("issue-3: entry_point is empty");
  });

  test("start settles the majority defaults with --yes and refuses a label difference without a terminal", async () => {
    const { triagePath, gathered, deps } = await prepared(join(fixture.root, "decisions"));
    for (const finding of gathered.triage.findings) if (finding.existing_poc.length === 0) rate(finding);
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    rate(byKey.get("issue-1")!, { severity: "medium", rating_source: "triage" });
    rate(byKey.get("issue-9")!, { validity: "invalid", rating_source: "triage" });
    writeTriage(triagePath, gathered.triage);
    const loaded = await gather(triagePath, deps, { includeCovered: false });
    expect(majorityFindings(loaded).map((finding) => finding.finding_key)).toEqual(["issue-2"]);
    const print = () => {};
    await expect(settleDecisions(loaded, { yes: true, ask: null, print })).rejects.toThrow("the triage differs from the labels for issue-1, issue-9");
    expect(majorityFindings(loaded)).toEqual([]);
    await expect(settleDecisions(await gather(triagePath, deps, { includeCovered: false }), { yes: false, ask: null, print })).rejects.toThrow("issue-1, issue-9");

    const answers = ["y", "l", "d"];
    const asked: string[] = [];
    const terminal = await gather(triagePath, deps, { includeCovered: false });
    expect(await settleDecisions(terminal, { yes: false, ask: async (question) => (asked.push(question), answers.shift()!), print })).toBe(true);
    expect(asked[0]).toContain("Use these default codebases?");
    const settled = new Map(terminal.triage.findings.map((finding) => [finding.finding_key, finding]));
    expect(settled.get("issue-1")).toMatchObject({ severity: "high", rating_source: "user" });
    expect(settled.get("issue-9")).toMatchObject({ selected: false, rating_source: "user" });
    expect(disagreeingFindings(terminal)).toEqual([]);
    expect(majorityFindings(terminal)).toEqual([]);

    const declined = await gather(triagePath, deps, { includeCovered: false });
    await expect(settleDecisions(declined, { yes: false, ask: async () => "n", print })).rejects.toThrow("set codebase and codebase_source user");
  });

  test("--commit pins a codebase to a commit it has and refuses one it lacks", async () => {
    const { triagePath } = await prepared(join(fixture.root, "pinned"));
    const checkedOut = spawnSync("git", ["-C", join(fixture.top, "code/beta"), "rev-parse", "HEAD"], { encoding: "utf-8" }).stdout.trim();
    expect(pinCommits(triagePath, { beta: checkedOut })).toEqual(["beta"]);
    expect(readTriage(triagePath).codebases.find((codebase) => codebase.key === "beta")!.commit_sha).toBe(checkedOut);
    expect(readTriage(triagePath).selection.list_confirmed_by_user).toBe(false);
    expect(() => pinCommits(triagePath, { beta: "f".repeat(40) })).toThrow("does not have commit");
    expect(() => pinCommits(triagePath, { gamma: checkedOut })).toThrow("is not a codebase of this batch");
    const report = await writeContext(
      { checkout: fixture.top, codebases: [], withScanGuidance: false, dir: join(fixture.root, "pinned-context"), commits: { beta: checkedOut }, confirm: { reviewRepo: true, codebases: true, threatModel: true } },
      harness().deps,
    );
    expect(readTriage(report.triage_path).codebases.find((codebase) => codebase.key === "beta")!.commit_sha).toBe(checkedOut);
  });

  test("an issue with rating labels and a null label_rating blocks start", async () => {
    const tools = harness({ labels: (issue) => (issue === 1 ? ["kind:finding", "impact:high", "likelihood:high"] : ["kind:finding"]) });
    const triagePath = await newBatch(tools.deps, join(fixture.root, "unrecorded-labels"));
    const gathered = await gather(triagePath, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    ready(gathered.triage, ["issue-1", "issue-9"]);
    for (const finding of gathered.triage.findings) {
      if (["issue-1", "issue-9"].includes(finding.finding_key)) Object.assign(finding, { label_rating: null, rating_source: "triage" });
    }
    writeTriage(triagePath, gathered.triage);
    const { blocking } = triageProblems(await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium" });
    expect(blocking).toEqual(["issue-1: label_rating is null but the issue has the rating labels impact:high, likelihood:high, record label_rating from them"]);
  });

  test("label checks match case, skip a malformed label_rating, run on selected issues only and name an unknown level", async () => {
    const labels: Record<number, string[]> = { 1: ["Impact:High", "Likelihood:High"], 2: ["impact:high", "likelihood:high"], 9: ["impact:urgent"], 7: ["impact:urgent"] };
    const tools = harness({ labels: (issue) => labels[issue] ?? ["kind:finding"] });
    const triagePath = await newBatch(tools.deps, join(fixture.root, "label-checks"));
    const gathered = await gather(triagePath, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    ready(gathered.triage, ["issue-1", "issue-2", "issue-9"]);
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    Object.assign(byKey.get("issue-1")!, { label_rating: null, rating_source: "triage" });
    byKey.get("issue-2")!.label_rating = { impact: "high", severity: "high" } as never;
    rate(byKey.get("issue-9")!, { label_rating: null, rating_source: "triage" });
    writeTriage(triagePath, gathered.triage);
    const { blocking } = triageProblems(await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium" });
    expect(blocking).toContain("issue-1: label_rating is null but the issue has the rating labels Impact:High, Likelihood:High, record label_rating from them");
    expect(blocking.filter((problem) => problem.startsWith("issue-2:"))).toEqual(["issue-2: label_rating is not a rating of impact, likelihood and severity"]);
    expect(blocking).toContain("issue-9: the label impact:urgent names no level of high, medium, low or informational, leave the issue out of the batch with --issues");
    expect(blocking.some((problem) => problem.startsWith("issue-7:"))).toBe(false);
  });

  test("a rating informational on some axes and not on others blocks start", async () => {
    const tools = harness();
    const triagePath = await newBatch(tools.deps, join(fixture.root, "mixed-informational"));
    const gathered = await gather(triagePath, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    ready(gathered.triage, ["issue-1"]);
    const issue1 = gathered.triage.findings.find((finding) => finding.finding_key === "issue-1")!;
    rate(issue1, { impact: "low", likelihood: "low", severity: "informational", label_rating: null, rating_source: "triage" });
    writeTriage(triagePath, gathered.triage);
    const { blocking } = triageProblems(await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "informational" });
    expect(blocking).toContain("issue-1: the rating is informational on some axes and not on others, informational applies to all three axes of impact, likelihood and severity");
  });

  test("a label_rating that contradicts the issue's rating labels blocks start", async () => {
    const tools = harness({ labels: (issue) => (issue === 1 ? ["impact:high", "likelihood:med"] : issue === 9 ? ["informational"] : ["kind:finding"]) });
    const triagePath = await newBatch(tools.deps, join(fixture.root, "contradicting-labels"));
    const gathered = await gather(triagePath, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    ready(gathered.triage, ["issue-1", "issue-9"]);
    const byKey = new Map(gathered.triage.findings.map((finding) => [finding.finding_key, finding]));
    rate(byKey.get("issue-1")!, { label_rating: { impact: "low", likelihood: "medium", severity: "low" }, impact: "low", severity: "low", rating_source: "labels" });
    rate(byKey.get("issue-9")!, { label_rating: { impact: "low", likelihood: "low", severity: "low" }, impact: "low", likelihood: "low", severity: "low", rating_source: "labels" });
    writeTriage(triagePath, gathered.triage);
    const { blocking } = triageProblems(await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "low" });
    expect(blocking).toEqual([
      "issue-1: label_rating impact low disagrees with the label impact:high",
      "issue-9: label_rating is not informational on all three axes, the issue has the informational label",
    ]);
  });

  test("a refused request leaves no job entry, a conflict keeps it, and an entry with no job id does not count as started", async () => {
    const checkedOut = spawnSync("git", ["-C", join(fixture.top, "code/beta"), "rev-parse", "HEAD"], { encoding: "utf-8" }).stdout.trim();
    for (const status of [400, 409]) {
      const tools = harness({}, status);
      const triagePath = await newBatch(tools.deps, join(fixture.root, `refused-${status}`));
      const gathered = await gather(triagePath, tools.deps, { includeCovered: false });
      seedFindings(gathered);
      ready(gathered.triage, ["issue-1"]);
      writeTriage(triagePath, gathered.triage);
      const checked = await gather(triagePath, tools.deps, { includeCovered: false });
      const planned = await planJobs(triagePath, checked, { minSeverity: "medium", targetToken: null, fetch: tools.deps.fetch });
      await expect(submitJobs(triagePath, planned, tools.client)).rejects.toThrow(status === 409 ? "or give it up with secstant poc start --abandon alpha" : "refused");
      const jobs = readTriage(triagePath).jobs;
      if (status === 400) expect(jobs).toEqual([]);
      else expect(jobs.map((job) => [job.codebase, job.poc_job_id, job.idempotency_key, job.request])).toEqual([["alpha", null, tools.posted[0].key!, tools.posted[0].body]]);
      expect(pinCommits(triagePath, { beta: checkedOut })).toEqual(["beta"]);
    }
  });

  test("an unknown submit outcome freezes the body it sent, and the next start resends that body with the same key", async () => {
    const tools = harness({}, 503);
    const triagePath = await newBatch(tools.deps, join(fixture.root, "pending-submit"));
    const gathered = await gather(triagePath, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    ready(gathered.triage, ["issue-1", "issue-9"]);
    writeTriage(triagePath, gathered.triage);
    const plan = async () => planJobs(triagePath, await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: tools.deps.fetch });
    await expect(submitJobs(triagePath, await plan(), tools.client)).rejects.toThrow("stays pending");
    const pending = readTriage(triagePath).jobs;
    expect(pending.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", null]]);
    const first = tools.posted[0];
    expect(pending[0].request).toEqual(first.body);
    expect(JSON.stringify(pending)).not.toContain(TARGET_TOKEN);

    const changed = readTriage(triagePath);
    const issue1 = changed.findings.find((finding) => finding.finding_key === "issue-1")!;
    issue1.impact = "medium";
    changed.findings.find((finding) => finding.finding_key === "issue-2")!.selected = true;
    expect(() => writeTriage(triagePath, changed)).toThrow("issue-1, issue-2: the PoC job request of alpha is not confirmed yet. Restore these findings to match the stored request");
    const unrelated = readTriage(triagePath);
    unrelated.findings.find((finding) => finding.finding_key === "issue-1")!.open_questions = ["asked again"];
    expect(() => writeTriage(triagePath, unrelated)).not.toThrow();
    const reset = readTriage(triagePath);
    reset.findings.find((finding) => finding.finding_key === "issue-1")!.open_questions = [];
    writeTriage(triagePath, reset);

    tools.control.refuse = null;
    const results = await submitJobs(triagePath, await plan(), tools.client);
    expect(results.map((result) => result.codebase)).toEqual(["alpha", "beta"]);
    const resent = tools.posted.slice(-2);
    expect(resent[0]).toEqual(first);
    expect(resent[1].key).toBe(readTriage(triagePath).jobs[1].idempotency_key);
    expect(resent[1].body.target.access.token).toBe(TARGET_TOKEN);
    const done = readTriage(triagePath).jobs;
    expect(done.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", "poc_1"], ["beta", "poc_2"]]);
    expect(done[0].request).toEqual(first.body);
    const later = readTriage(triagePath);
    later.findings.find((finding) => finding.finding_key === "issue-1")!.impact = "medium";
    later.findings.find((finding) => finding.finding_key === "issue-2")!.selected = true;
    expect(() => writeTriage(triagePath, later)).toThrow("issue-1, issue-2: the request of alpha is in PoC job poc_1 and cannot change");
  });

  test("a resend that starts one pending request and fails on the next names the started job", async () => {
    const tools = harness();
    const triagePath = await newBatch(tools.deps, join(fixture.root, "partial-resend"));
    const gathered = await gather(triagePath, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    ready(gathered.triage, ["issue-1", "issue-9"]);
    writeTriage(triagePath, gathered.triage);
    const planned = await planJobs(triagePath, await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: tools.deps.fetch });
    const triage = readTriage(triagePath);
    triage.jobs = planned.map((job) => ({ codebase: job.codebase, poc_job_id: null, idempotency_key: job.idempotency_key, request: { ...job.request, target: { ...job.request.target, access: { token: null } } }, confirmed_list_sha256: job.confirmed_list_sha256 }));
    writeTriage(triagePath, triage);
    tools.control.refuse = 503;
    tools.control.refuseCodebase = "beta";
    let fields: Record<string, unknown> = {};
    try {
      await submitJobs(triagePath, await planJobs(triagePath, await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: tools.deps.fetch }), tools.client);
    } catch (error) {
      expect((error as Error).message).toContain("already started: alpha as poc_1");
      fields = (error as { fields: Record<string, unknown> }).fields;
    }
    expect(fields.started).toEqual([{ codebase: "alpha", poc_job_id: "poc_1" }]);
  });

  test("keeping the labels of an issue the triage found invalid makes it valid", () => {
    const finding = emptyFinding("issue-9", { kind: "issue", repository: "example/review", number: 9 });
    rate(finding, { validity: "invalid", rating_source: "triage", impact: "low", likelihood: "low", severity: "low" });
    resolveDisagreement(finding, "labels");
    expect(finding).toMatchObject({ validity: "valid", rating_source: "user", impact: "high", likelihood: "medium", severity: "high" });
    const taken = emptyFinding("issue-9", { kind: "issue", repository: "example/review", number: 9 });
    rate(taken, { validity: "invalid", rating_source: "triage" });
    taken.selected = true;
    resolveDisagreement(taken, "triage");
    expect(taken).toMatchObject({ validity: "invalid", rating_source: "user", selected: false, regenerate: false });
  });

  test("a changed threat-model copy stops start", async () => {
    const { triagePath, gathered, deps } = await prepared(join(fixture.root, "changed"));
    ready(gathered.triage, ["issue-1"]);
    writeTriage(triagePath, gathered.triage);
    writeFileSync(join(fixture.root, "changed", "threat-model", "impact.md"), "edited\n");
    await expect(planJobs(triagePath, gathered, { minSeverity: "medium", targetToken: null, fetch: deps.fetch })).rejects.toThrow("changed after the user confirmed");
  });
});

describe("poc access flag", () => {
  const SERVICE_URL = "https://scan.example.com";
  const credentials = { clientId: "client_1", apiUrl: "https://api.workos.example", accessToken: "a", refreshToken: "r", organizationId: null };

  function storeStaff(staff: boolean): void {
    const path = join(configHome, "secstant", "credentials.json");
    const file = JSON.parse(readFileSync(path, "utf-8"));
    file.servers[SERVICE_URL].staff = staff;
    writeFileSync(path, JSON.stringify(file));
  }

  test("a token refresh for the same user keeps the flag and a new user drops it", async () => {
    mkdirSync(join(configHome, "secstant"), { recursive: true });
    await writeCredentials(SERVICE_URL, { ...credentials, user: { id: "user_1", email: null, name: null } }, true);
    storeStaff(true);
    await writeCredentials(SERVICE_URL, { ...credentials, accessToken: "b", user: { id: "user_1", email: null, name: null } });
    expect(readSignIn(SERVICE_URL)?.staff).toBe(true);
    await writeCredentials(SERVICE_URL, { ...credentials, user: { id: "user_2", email: null, name: null } });
    expect(readSignIn(SERVICE_URL)?.staff).toBe(false);
  });

  test("the cached poc value is kept for the same user and organisation and dropped for another of either", async () => {
    mkdirSync(join(configHome, "secstant"), { recursive: true });
    const user = { id: "user_1", email: null, name: null };
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_a", user }, true, { staff: false, poc: true });
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_a", accessToken: "b", user });
    expect(readSignIn(SERVICE_URL)?.poc).toBe(true);
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_b", user });
    expect(readSignIn(SERVICE_URL)?.poc).toBeUndefined();
    expect(pocAccess(readSignIn(SERVICE_URL))).toBe(false);
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_b", user }, true, { staff: false, poc: true });
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_b", user: { ...user, id: "user_2" } });
    expect(readSignIn(SERVICE_URL)?.poc).toBeUndefined();
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_b", user }, true, { staff: true, poc: false });
    expect(readSignIn(SERVICE_URL)).toMatchObject({ staff: true, poc: false });
    expect(pocAccess(readSignIn(SERVICE_URL))).toBe(false);
  });

  test("a /me result read for one organisation is refused once the sign-in moved to another", async () => {
    mkdirSync(join(configHome, "secstant"), { recursive: true });
    const user = { id: "user_1", email: null, name: null };
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_a", user }, true, { staff: false });
    const readFor = readSignIn(SERVICE_URL)!;
    await writeCredentials(SERVICE_URL, { ...credentials, organizationId: "org_b", user }, true, { staff: false, poc: false });
    expect(await writeAccessFlags(SERVICE_URL, readFor, { staff: false, poc: true })).toBe(false);
    expect(readSignIn(SERVICE_URL)).toMatchObject({ organizationId: "org_b", poc: false });
    expect(await writeAccessFlags(SERVICE_URL, readSignIn(SERVICE_URL)!, { staff: false, poc: true })).toBe(true);
    expect(readSignIn(SERVICE_URL)?.poc).toBe(true);
  });

  async function help(staff: boolean | null, args: string[] = ["--help"], poc?: boolean): Promise<{ out: string; code: number }> {
    const home = mkdtempSync(join(tmpdir(), "secstant-help-"));
    mkdirSync(join(home, "secstant"));
    const entry = { ...credentials, user: { id: "user_1" }, tokens: "file", ...(staff === null ? {} : { staff }), ...(poc === undefined ? {} : { poc }) };
    writeFileSync(join(home, "secstant", "credentials.json"), JSON.stringify({ version: 2, service: SERVICE_URL, servers: { [SERVICE_URL]: entry } }));
    const child = Bun.spawn([process.execPath, "--no-env-file", "src/index.ts", ...args], {
      cwd: join(import.meta.dir, ".."),
      env: { PATH: process.env.PATH ?? "", XDG_CONFIG_HOME: home, SECSTANT_CREDENTIALS_STORE: "file", SECSTANT_GH_LOGIN: "off" },
      stdout: "pipe",
      stderr: "pipe",
    });
    const out = (await new Response(child.stdout).text()) + (await new Response(child.stderr).text());
    const code = await child.exited;
    rmSync(home, { recursive: true, force: true });
    return { out, code };
  }

  test("help omits poc commands when the cached flag is false and lists them when true", async () => {
    expect((await help(false)).out).not.toContain("poc");
    expect((await help(null)).out).not.toContain("poc");
    const staff = await help(true);
    for (const command of ["poc context", "poc findings", "poc triage check", "poc start", "poc list", "poc show", "poc cancel", "poc fetch"]) {
      expect(staff.out).toContain(`secstant ${command}`);
    }
  });

  test("a cached poc value decides the help and a sign-in without one falls back to staff", async () => {
    const member = await help(false, ["--help"], true);
    expect(member.out).toContain("secstant poc start");
    expect(member.out.toLowerCase()).not.toContain("staff");
    expect((await help(true, ["--help"], false)).out).not.toContain("poc");
    expect((await help(null, ["--help"], false)).out).not.toContain("poc");
    const list = await help(false, ["poc", "list", "--help"], true);
    expect(list.out).toContain("Every job this sign-in can read");
    expect(list.out.toLowerCase()).not.toContain("staff");
  });

  type MeReply = (organizationId: string) => Response;

  async function login(args: string[], me: MeReply, prior?: { args: string[]; me: MeReply; userId?: string }): Promise<{ out: string; code: number; help: string; meReads: string[]; priorOut: string }> {
    let step: { args: string[]; me: MeReply; userId?: string } = prior ?? { args, me };
    const home = mkdtempSync(join(tmpdir(), "secstant-login-"));
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const organizationOf = new Map<string, string>();
    const meReads: string[] = [];
    let issued = 0;
    const tokens = (organizationId: string) => {
      const access = `${encode({ alg: "RS256" })}.${encode({ sub: step.userId ?? "user_1", sid: `session_${++issued}`, exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
      organizationOf.set(access, organizationId);
      return Response.json({ access_token: access, refresh_token: `refresh_${issued}`, organization_id: organizationId, user: { id: step.userId ?? "user_1", email: "person@example.com", first_name: "P", last_name: "R" } });
    };
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/user_management/authorize/device") {
          return Response.json({ device_code: "device", user_code: "ABCD-EFGH", verification_uri: `${url.origin}/device`, verification_uri_complete: `${url.origin}/device?user_code=ABCD-EFGH`, expires_in: 300, interval: 0.01 });
        }
        if (url.pathname === "/user_management/authenticate") {
          const form = new URLSearchParams(await request.text());
          return tokens(form.get("grant_type") === "refresh_token" ? (form.get("organization_id") ?? "org_a") : "org_a");
        }
        const organizationId = organizationOf.get(request.headers.get("Authorization")?.replace(/^Bearer /, "") ?? "");
        if (!organizationId) return Response.json({ error: { code: "expired", message: "no" } }, { status: 401 });
        if (url.pathname === "/portal/v1/accounts") {
          const accounts = [{ id: "account-a", name: "Acme", workosOrganisationId: "org_a" }, { id: "account-b", name: "Beta", workosOrganisationId: "org_b" }];
          return Response.json({ accounts: step.args.includes("--account") ? accounts : accounts.slice(0, 1) });
        }
        if (url.pathname === "/portal/v1/company") {
          const beta = organizationId === "org_b";
          return Response.json({
            user: {},
            company: { id: beta ? "account-b" : "account-a", workosOrganisationId: organizationId, name: beta ? "Beta" : "Acme", portalUrl: "", billingUrl: "", accountRole: "member", permissions: [], scanEstimateCostLimitUsd: null, credits: null },
          });
        }
        if (url.pathname === "/portal/v1/company/units") return Response.json({ units: [] });
        if (url.pathname === "/portal/v1/me") {
          meReads.push(organizationId);
          return step.me(organizationId);
        }
        return Response.json({ error: { code: "not_found", message: "Not found" } }, { status: 404 });
      },
    });
    const env = {
      PATH: process.env.PATH ?? "",
      XDG_CONFIG_HOME: home,
      SECSTANT_CREDENTIALS_STORE: "file",
      SECSTANT_GH_LOGIN: "off",
      SECSTANT_SERVICE: server.url.origin,
      SECSTANT_WORKOS_API_URL: server.url.origin,
      SECSTANT_WORKOS_CLIENT_ID: "client_1",
    };
    const run = async (argv: string[]) => {
      const child = Bun.spawn([process.execPath, "--no-env-file", "src/index.ts", ...argv], { cwd: join(import.meta.dir, ".."), env, stdout: "pipe", stderr: "pipe" });
      const out = (await new Response(child.stdout).text()) + (await new Response(child.stderr).text());
      return { out, code: await child.exited };
    };
    try {
      let priorOut = "";
      if (prior) {
        const first = await run(["login", "--no-browser", ...prior.args]);
        expect(first.code).toBe(0);
        priorOut = first.out;
        meReads.length = 0;
        step = { args, me };
      }
      const signedIn = await run(["login", "--no-browser", ...args]);
      const help = await run(["--help"]);
      return { ...signedIn, help: help.out, meReads, priorOut };
    } finally {
      await server.stop(true);
      rmSync(home, { recursive: true, force: true });
    }
  }

  for (const args of [[], ["--account", "Beta"]]) {
    test(`secstant login ${args.join(" ")} stores poc from /me and shows the poc commands to a member`.replace("  ", " "), async () => {
      const member = await login(args, () => Response.json({ workosUserId: "user_1", staff: false, poc: true }));
      expect(member.code).toBe(0);
      expect(member.meReads.length).toBeGreaterThan(0);
      expect(member.help).toContain("secstant poc start");
      const customer = await login(args, () => Response.json({ workosUserId: "user_1", staff: false, poc: false }));
      expect(customer.code).toBe(0);
      expect(customer.help).not.toContain("poc");
    });
  }

  const unavailable = () => Response.json({ error: { code: "portal_unavailable", message: "down" } }, { status: 503 });

  for (const [first, second] of [[[], []], [["--account", "Acme"], ["--account", "Beta"]]]) {
    const label = `secstant login ${second.join(" ")}`.trim();

    test(`${label} warns a member when the PoC access cannot be checked`, async () => {
      const result = await login(second, unavailable, { args: first, me: () => Response.json({ workosUserId: "user_1", staff: false, poc: true }) });
      expect(result.code).toBe(0);
      expect(result.meReads.length).toBeGreaterThan(0);
      expect(result.out).toContain("could not check the PoC access of this sign-in");
      expect(result.out).toContain("PoC access could not be checked");
    });

    test(`${label} shows a customer no PoC text when /me fails`, async () => {
      const result = await login(second, unavailable, { args: first, me: () => Response.json({ workosUserId: "user_1", staff: false, poc: false }) });
      expect(result.code).toBe(0);
      expect(result.meReads.length).toBeGreaterThan(0);
      expect(result.priorOut.toLowerCase()).not.toContain("poc");
      expect(result.out.toLowerCase()).not.toContain("poc");
      expect(result.help).not.toContain("poc");
    });
  }

  test("a customer's secstant login over another user's PoC sign-in shows no PoC text when /me fails", async () => {
    const result = await login([], unavailable, { args: [], me: () => Response.json({ workosUserId: "user_2", staff: false, poc: true }), userId: "user_2" });
    expect(result.code).toBe(0);
    expect(result.meReads.length).toBeGreaterThan(0);
    expect(result.out.toLowerCase()).not.toContain("poc");
    expect(result.help).not.toContain("poc");
  });

  test("a first secstant login shows no PoC text when /me fails", async () => {
    const result = await login([], unavailable);
    expect(result.code).toBe(0);
    expect(result.out.toLowerCase()).not.toContain("poc");
  });

  test("a non-staff user sees poc as an unknown command, and a typed command still has its help", async () => {
    const bare = await help(false, ["poc"]);
    expect(bare.code).toBe(2);
    expect(bare.out).toContain("unknown command: poc");
    const typed = await help(false, ["poc", "start", "--help"]);
    expect(typed.code).toBe(0);
    expect(typed.out).toContain("Usage: secstant poc start");
  });
});

describe("poc service paths and messages", () => {
  function refusing(status: number, code: string) {
    const stub = githubAndService(SERVICE, () => Response.json({ error: { code, message: "refused" } }, { status }));
    return { client: new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 })), captured: stub.captured };
  }

  async function message(work: Promise<unknown>): Promise<string> {
    const error = await work.then(() => null, (caught: unknown) => caught);
    expect(error).not.toBeNull();
    return errorText(error);
  }

  test("every PoC call uses the poc paths of the service", async () => {
    const { client, captured } = refusing(404, "not_found");
    const body = { findings: [] } as unknown as PocJobRequest;
    for (const call of [
      () => client.createPocJob(body, "key_1"),
      () => client.listPocJobs({ createdBy: "any" }),
      () => client.getPocJob("poc_1"),
      () => client.getPocFinding("poc_1", "issue-1"),
      () => client.cancelPocJob("poc_1"),
      () => client.pocScanFindings("scan_1"),
    ]) {
      await call().catch(() => undefined);
    }
    expect(captured.map((request) => `${request.method} ${new URL(request.url).pathname}`)).toEqual([
      "POST /portal/v1/poc/jobs",
      "GET /portal/v1/poc/jobs",
      "GET /portal/v1/poc/jobs/poc_1",
      "GET /portal/v1/poc/jobs/poc_1/findings/issue-1",
      "POST /portal/v1/poc/jobs/poc_1/cancel",
      "GET /portal/v1/poc/scans/scan_1/findings",
    ]);
  });

  test("a refused PoC call names a sign-in with PoC access, an unknown scan and an unchecked access", async () => {
    const notFound = await message(refusing(404, "not_found").client.listPocJobs({ createdBy: "me" }));
    expect(notFound).toContain("a sign-in with PoC access");
    const scan = await message(refusing(404, "scan_not_found").client.pocScanFindings("scan_9"));
    expect(scan).toContain("The scan is not in the signed-in account or does not exist.");
    const unavailable = await message(refusing(503, "portal_unavailable").client.getPocJob("poc_1"));
    expect(unavailable).toContain("PoC access could not be checked");
    const me = await message(refusing(503, "portal_unavailable").client.me());
    expect(me).toContain("PoC access could not be checked");
    for (const text of [notFound, scan, unavailable, me]) expect(text.toLowerCase()).not.toContain("staff");
  });
});

describe("poc commands", () => {
  const infos: string[] = [];

  async function command(path: string, values: Record<string, string | boolean>, positionals: string[] = []) {
    const input = new CommandInput(positionals, { json: true, ...values });
    const context = new ServiceContext(input);
    spyOn(context, "info").mockImplementation((text: string) => void infos.push(text));
    const printed: unknown[] = [];
    spyOn(context, "printJson").mockImplementation((value) => void printed.push(value));
    const spec = customerGroup.commands.find((entry) => entry.path.join(" ") === path)!;
    const code = await spec.run(context, input);
    return { code, printed: printed[0] as Record<string, unknown> };
  }

  async function withStubs<T>(run: (tools: ReturnType<typeof harness>) => Promise<T>, github: GithubOptions = {}, refuse: number | null = null): Promise<T> {
    const tools = harness(github, refuse);
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(tools.deps.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(tools.client);
    try {
      return await run(tools);
    } finally {
      service.mockRestore();
      network.mockRestore();
    }
  }

  test("context, findings and start --yes submit one job per codebase, and start without --yes asks first", async () => {
    await withStubs(async ({ posted }) => {
      const dir = join(fixture.root, "commands");
      const context = await command("poc context", { checkout: fixture.top, dir, yes: true });
      const triagePath = context.printed.triage_path as string;
      expect(context.printed.selected_codebases).toEqual(["alpha", "beta"]);
      const findings = await command("poc findings", { triage: triagePath });
      expect(findings.printed.added_to_triage).toBe(9);
      const triage = readTriage(triagePath);
      for (const finding of triage.findings) {
        if (finding.existing_poc.length > 0) continue;
        rate(finding);
        finding.selected = ["issue-1", "issue-9"].includes(finding.finding_key);
        finding.open_questions = [];
        if (finding.finding_key === "issue-7") finding.quotes_match_commit = false;
      }
      writeTriage(triagePath, triage);
      await expect(command("poc start", { triage: triagePath })).rejects.toThrow("pass --yes");
      expect(posted).toHaveLength(0);
      const check = await command("poc triage check", {}, [triagePath]);
      expect(check.code).toBe(1);
      expect(check.printed.problems).toEqual(["the user has not answered which existing PoCs to regenerate", "the user has not confirmed the list of PoCs to generate"]);
      const started = await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
      expect((started.printed.jobs as { codebase: string }[]).map((job) => job.codebase).sort()).toEqual(["alpha", "beta"]);
      expect(posted.map((entry) => entry.body.findings.map((finding) => finding.finding_key))).toEqual([["issue-1"], ["issue-9"]]);
      expect(readTriage(triagePath).selection).toEqual({ regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true });
      await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("the batch has started its jobs");
      expect(posted).toHaveLength(2);
    });
  });

  test("start refuses an untriaged candidate and sends nothing", async () => {
    await withStubs(async ({ posted }) => {
      const dir = join(fixture.root, "commands-refused");
      const context = await command("poc context", { checkout: fixture.top, dir, yes: true });
      await command("poc findings", { triage: context.printed.triage_path as string });
      await expect(command("poc start", { triage: context.printed.triage_path as string, yes: true })).rejects.toThrow("issue-1: validity is not one of");
      expect(posted).toHaveLength(0);
    });
  });

  test("start without a terminal and without --yes refuses even with stored confirmations, and --include-covered clears the list confirmation", async () => {
    await withStubs(async ({ posted }) => {
      const dir = join(fixture.root, "commands-no-terminal");
      const context = await command("poc context", { checkout: fixture.top, dir, yes: true });
      const triagePath = context.printed.triage_path as string;
      await command("poc findings", { triage: triagePath });
      const triage = readTriage(triagePath);
      for (const finding of triage.findings) {
        rate(finding);
        if (finding.existing_poc.length === 0) finding.selected = finding.finding_key === "issue-1";
        finding.open_questions = [];
        if (finding.finding_key === "issue-7") finding.quotes_match_commit = false;
      }
      triage.selection = { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true };
      writeTriage(triagePath, triage);
      await expect(command("poc start", { triage: triagePath })).rejects.toThrow("--yes");
      expect(posted).toHaveLength(0);
      await expect(command("poc start", { triage: triagePath, "include-covered": true })).rejects.toThrow("--yes");
      expect(posted).toHaveLength(0);
      expect(readTriage(triagePath).selection.list_confirmed_by_user).toBe(false);
    });
  });

  test("a PoC comment that appears after seeding refreshes existing_poc at findings and at start, and deselects the finding", async () => {
    const marked = new Set<number>();
    await withStubs(
      async ({ posted }) => {
        const dir = join(fixture.root, "commands-refresh");
        const context = await command("poc context", { checkout: fixture.top, dir, yes: true });
        const triagePath = context.printed.triage_path as string;
        await command("poc findings", { triage: triagePath });
        const triage = readTriage(triagePath);
        for (const finding of triage.findings) {
          if (finding.existing_poc.length > 0) continue;
          rate(finding);
          finding.selected = ["issue-1", "issue-9"].includes(finding.finding_key);
          finding.open_questions = [];
          if (finding.finding_key === "issue-7") finding.quotes_match_commit = false;
        }
        triage.selection = { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true };
        writeTriage(triagePath, triage);
        marked.add(1);
        await command("poc findings", { triage: triagePath });
        const refreshed = readTriage(triagePath);
        expect(refreshed.findings.find((finding) => finding.finding_key === "issue-1")).toMatchObject({ existing_poc: [{ kind: "secstant_comment" }], selected: false, regenerate: false });
        expect(refreshed.selection).toEqual({ regenerate_existing_confirmed_by_user: false, list_confirmed_by_user: false });
        expect(infos).toContain("issue-1: an existing PoC appeared, it is no longer selected");
        marked.add(9);
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("no finding is selected");
        expect(readTriage(triagePath).findings.find((finding) => finding.finding_key === "issue-9")).toMatchObject({ existing_poc: [{ kind: "secstant_comment" }], selected: false, regenerate: false });
        expect(infos).toContain("issue-9: an existing PoC appeared, it is no longer selected");
        expect(posted).toHaveLength(0);
      },
      { comments: (issue) => (marked.has(issue) ? [`<!-- secstant-poc issue-${issue} ${"b".repeat(64)} -->\n## Verdict`] : []) },
    );
  });

  test("after the jobs started, findings outside a job still get their existing_poc refreshed", async () => {
    const marked = new Set<number>();
    await withStubs(
      async ({ posted }) => {
        const dir = join(fixture.root, "commands-refresh-started");
        const context = await command("poc context", { checkout: fixture.top, dir, yes: true });
        const triagePath = context.printed.triage_path as string;
        await command("poc findings", { triage: triagePath });
        const triage = readTriage(triagePath);
        for (const finding of triage.findings) {
          if (finding.existing_poc.length > 0) continue;
          rate(finding);
          finding.selected = finding.finding_key === "issue-1";
          finding.open_questions = [];
          if (finding.finding_key === "issue-7") finding.quotes_match_commit = false;
        }
        writeTriage(triagePath, triage);
        await command("poc start", { triage: triagePath, yes: true });
        expect(posted).toHaveLength(1);
        marked.add(1);
        marked.add(2);
        await command("poc findings", { triage: triagePath });
        const refreshed = new Map(readTriage(triagePath).findings.map((finding) => [finding.finding_key, finding]));
        expect(refreshed.get("issue-2")!.existing_poc).toEqual([{ kind: "secstant_comment" }]);
        expect(refreshed.get("issue-1")).toMatchObject({ existing_poc: [], selected: true });
        const check = await command("poc triage check", {}, [triagePath]);
        expect(check.printed.problems).not.toContain("issue-1: existing_poc does not match the checkout and the issue comments");
      },
      { comments: (issue) => (marked.has(issue) ? [`<!-- secstant-poc issue-${issue} ${"b".repeat(64)} -->\n## Verdict`] : []) },
    );
  });

  async function triaged(name: string, selected: string[]): Promise<string> {
    const context = await command("poc context", { checkout: fixture.top, dir: join(fixture.root, name), yes: true });
    const triagePath = context.printed.triage_path as string;
    await command("poc findings", { triage: triagePath });
    const triage = readTriage(triagePath);
    for (const finding of triage.findings) {
      if (finding.existing_poc.length > 0) continue;
      rate(finding);
      finding.selected = selected.includes(finding.finding_key);
      finding.open_questions = [];
      if (finding.finding_key === "issue-7") finding.quotes_match_commit = false;
    }
    writeTriage(triagePath, triage);
    return triagePath;
  }

  test("each job entry is written just before its own request, so a refusal leaves none for a codebase never sent", async () => {
    await withStubs(
      async ({ posted }) => {
        const triagePath = await triaged("commands-entry-per-request", ["issue-1", "issue-9"]);
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("stays pending");
        expect(posted.map((entry) => entry.body.target.label)).toEqual(["alpha"]);
        expect(readTriage(triagePath).jobs.map((job) => job.codebase)).toEqual(["alpha"]);
      },
      {},
      503,
    );
  });

  test("a pending request is not resent while a triage gate fails, and goes out with its key once the gates pass", async () => {
    await withStubs(
      async ({ posted, control }) => {
        const triagePath = await triaged("commands-pending-then-gate", ["issue-1"]);
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("stays pending");
        const triage = readTriage(triagePath);
        Object.assign(triage.findings.find((finding) => finding.finding_key === "issue-9")!, { selected: true, validity: null });
        writeTriage(triagePath, triage);
        control.refuse = null;
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("issue-9: validity is not one of");
        expect(posted).toHaveLength(1);
        const fixed = readTriage(triagePath);
        rate(fixed.findings.find((finding) => finding.finding_key === "issue-9")!);
        writeTriage(triagePath, fixed);
        const started = await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        expect(posted.map((entry) => entry.body.target.label)).toEqual(["alpha", "alpha", "beta"]);
        expect(posted[1].key).toBe(posted[0].key);
        expect(posted[1].body).toEqual(posted[0].body);
        expect(started.printed.jobs.map((job: { codebase: string; resent: boolean }) => [job.codebase, job.resent])).toEqual([["alpha", true], ["beta", false]]);
      },
      {},
      503,
    );
  });

  test("a label difference holds a pending request, and a service error after its resend names the started job", async () => {
    await withStubs(
      async ({ posted, control }) => {
        const triagePath = await triaged("commands-pending-then-labels", ["issue-1", "issue-9"]);
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("stays pending");
        const raw = JSON.parse(readFileSync(triagePath, "utf-8"));
        Object.assign(raw.findings.find((finding: TriageFinding) => finding.finding_key === "issue-9"), { validity: "invalid", rating_source: "triage" });
        writeFileSync(triagePath, JSON.stringify(raw));
        control.refuse = null;
        let failure: { message: string; code: string } | null = null;
        try {
          await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        } catch (error) {
          failure = error as typeof failure;
        }
        expect(failure!.code).toBe("label_disagreement");
        expect(failure!.message).toStartWith("nothing was started, the triage differs from the labels for issue-9");
        expect(posted).toHaveLength(1);
      },
      {},
      503,
    );
    await withStubs(
      async ({ control }) => {
        const triagePath = await triaged("commands-pending-then-refused", ["issue-1", "issue-9"]);
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("stays pending");
        control.refuseCodebase = "beta";
        let failure: { message: string; code: string; fields: Record<string, unknown> } | null = null;
        try {
          await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        } catch (error) {
          failure = error as typeof failure;
        }
        expect(failure!.code).toBe("portal_unavailable");
        expect(failure!.message).toContain("already started: alpha as poc_1");
        expect(failure!.fields.started).toEqual([{ codebase: "alpha", poc_job_id: "poc_1" }]);
      },
      {},
      503,
    );
  });

  test("a pending request whose findings changed in the file is not resent, and the error names both ways out", async () => {
    await withStubs(
      async ({ posted, control }) => {
        const triagePath = await triaged("commands-pending-edited", ["issue-1"]);
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("stays pending");
        const raw = JSON.parse(readFileSync(triagePath, "utf-8"));
        Object.assign(raw.findings.find((finding: TriageFinding) => finding.finding_key === "issue-1"), { impact: "medium", rating_source: "user" });
        writeFileSync(triagePath, JSON.stringify(raw));
        control.refuse = null;
        let failure: { message: string; code: string } | null = null;
        try {
          await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        } catch (error) {
          failure = error as typeof failure;
        }
        expect(failure!.code).toBe("triage_incomplete");
        expect(failure!.message).toContain("nothing was started");
        expect(failure!.message).toContain("issue-1: the PoC job request of alpha is not confirmed yet. Restore these findings to match the stored request");
        expect(failure!.message).toContain("check secstant poc list for a job it may have started and run poc start --abandon alpha");
        expect(posted).toHaveLength(1);
        await command("poc start", { triage: triagePath, abandon: "alpha", yes: true });
        await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        expect(posted).toHaveLength(2);
        expect(posted[1].key).not.toBe(posted[0].key);
        expect(posted[1].body.findings[0].triage.impact).toBe("medium");
      },
      {},
      503,
    );
  });

  test("--include-covered selects covered findings before the label decisions, so one run reaches their differences", async () => {
    let marked = true;
    await withStubs(
      async () => {
        const triagePath = await triaged("commands-covered-decisions", ["issue-9"]);
        const raw = JSON.parse(readFileSync(triagePath, "utf-8"));
        const covered = raw.findings.find((finding: TriageFinding) => finding.finding_key === "issue-1");
        rate(covered, { validity: "invalid", rating_source: "triage" });
        covered.open_questions = [];
        writeFileSync(triagePath, JSON.stringify(raw));
        let failure: { message: string; code: string } | null = null;
        try {
          await command("poc start", { triage: triagePath, yes: true, "include-covered": true, token: TARGET_TOKEN });
        } catch (error) {
          failure = error as typeof failure;
        }
        expect(failure!.code).toBe("label_disagreement");
        expect(failure!.message).toContain("the triage differs from the labels for issue-1");
        marked = false;
      },
      { comments: (issue) => (marked && issue === 1 ? [`<!-- secstant-poc issue-1 ${"b".repeat(64)} -->\n## Verdict`] : []) },
    );
  });

  test("a commit change on a codebase with a pending request is refused before anything is resent", async () => {
    await withStubs(
      async ({ posted, control }) => {
        const triagePath = await triaged("commands-pending-commit", ["issue-1"]);
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("stays pending");
        control.refuse = null;
        const other = "f".repeat(40);
        await expect(command("poc start", { triage: triagePath, yes: true, commit: `alpha=${other}` })).rejects.toThrow("its commit cannot change");
        expect(posted).toHaveLength(1);
      },
      {},
      503,
    );
  });

  test("a pending request that keeps failing names its exit, and --abandon removes it only with confirmation and never a started job", async () => {
    await withStubs(
      async ({ control }) => {
        const triagePath = await triaged("commands-abandon", ["issue-1", "issue-9"]);
        control.refuseCodebase = "alpha";
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("stays pending");
        const key = readTriage(triagePath).jobs[0].idempotency_key;
        let message = "";
        try {
          await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        } catch (error) {
          message = (error as Error).message;
        }
        expect(message).toContain(`the request of alpha under the idempotency key ${key} got status 503`);
        expect(message).toContain("poc start --abandon alpha");
        await expect(command("poc start", { triage: triagePath, abandon: "alpha" })).rejects.toThrow("--yes");
        expect(readTriage(triagePath).jobs).toHaveLength(1);
        infos.length = 0;
        const abandoned = await command("poc start", { triage: triagePath, abandon: "alpha", yes: true });
        expect(abandoned.printed).toMatchObject({ abandoned: "alpha", idempotency_key: key });
        expect(infos.join("\n")).toContain("secstant poc list");
        expect(readTriage(triagePath).jobs).toEqual([]);
        control.refuse = null;
        await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        await expect(command("poc start", { triage: triagePath, abandon: "alpha", yes: true })).rejects.toThrow("has PoC job poc_1");
      },
      {},
      503,
    );
  });

  test("narrowing the inputs names each pending request, which poc start resends unchanged", async () => {
    await withStubs(
      async () => {
        const triagePath = await triaged("commands-pending-narrow", ["issue-1"]);
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("stays pending");
        infos.length = 0;
        const narrowed = await command("poc findings", { triage: triagePath, issues: "9" });
        const note = "alpha: its PoC job request is pending with issue-1, poc start resends it unchanged whatever the inputs say";
        expect(infos).toContain(note);
        expect(narrowed.printed.pending_requests).toEqual([note]);
      },
      {},
      503,
    );
  });

  test("a finding the user dropped is not selected again when a PoC comment comes and goes", async () => {
    const marked = new Set<number>();
    await withStubs(
      async () => {
        const triagePath = await triaged("commands-dropped", ["issue-1"]);
        marked.add(2);
        marked.add(1);
        await command("poc findings", { triage: triagePath });
        expect(readTriage(triagePath).findings.find((finding) => finding.finding_key === "issue-1")).toMatchObject({ selected: false, deselected_by: "existing_poc" });
        marked.clear();
        await command("poc findings", { triage: triagePath });
        const byKey = new Map(readTriage(triagePath).findings.map((finding) => [finding.finding_key, finding]));
        expect(byKey.get("issue-1")).toMatchObject({ selected: true, deselected_by: null });
        expect(byKey.get("issue-2")!.selected).toBe(false);
      },
      { comments: (issue) => (marked.has(issue) ? [`<!-- secstant-poc issue-${issue} ${"b".repeat(64)} -->\n## Verdict`] : []) },
    );
  });

  test("a job entry without its request is refused, with a job id or without one", async () => {
    const dir = mkdtempSync(join(tmpdir(), "secstant-bad-job-"));
    const triagePath = await newBatch(harness().deps, dir);
    const triage = JSON.parse(readFileSync(triagePath, "utf-8"));
    for (const poc_job_id of [null, "poc_1"]) {
      triage.jobs = [{ codebase: "alpha", poc_job_id, idempotency_key: "key-1" }];
      writeFileSync(triagePath, JSON.stringify(triage));
      expect(() => readTriage(triagePath)).toThrow("jobs[0] has no request");
      triage.jobs = [{ codebase: "alpha", poc_job_id, idempotency_key: "key-1", request: { findings: [], target: {} } }];
      writeFileSync(triagePath, JSON.stringify(triage));
      expect(() => readTriage(triagePath)).toThrow("jobs[0].request is not a PoC job request for alpha with at least one finding");
    }
    rmSync(dir, { recursive: true, force: true });
  });

  test("a codebase the service refused can be started after another codebase started, and inputs can still change", async () => {
    await withStubs(
      async ({ posted, control }) => {
        control.refuseCodebase = "beta";
        const triagePath = await triaged("commands-partial", ["issue-1", "issue-9"]);
        await expect(command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("already started: alpha as poc_1");
        expect(readTriage(triagePath).jobs.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", "poc_1"]]);
        control.refuse = null;
        const started = await command("poc start", { triage: triagePath, yes: true, token: TARGET_TOKEN });
        expect((started.printed.jobs as { codebase: string; submitted: boolean }[]).map((job) => [job.codebase, job.submitted])).toEqual([["alpha", false], ["beta", true]]);
        expect(posted.map((entry) => entry.body.target.label)).toEqual(["alpha", "beta", "beta"]);
        expect(started.printed.selection_changes).toEqual([]);
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("the batch has started its jobs");
        const narrowed = await command("poc findings", { triage: triagePath, issues: "1,9" });
        expect((narrowed.printed.candidates as unknown[]).length).toBe(2);
      },
      {},
      413,
    );
  });

  test("a pending submit goes out once the triage gates pass, and a new issue in its codebase is seeded unselected", async () => {
    let opened = false;
    await withStubs(
      async ({ posted, control }) => {
        const triagePath = await triaged("commands-pending-new-issue", ["issue-1"]);
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("stays pending");
        control.refuse = null;
        opened = true;
        const started = await command("poc start", { triage: triagePath, yes: true });
        expect((started.printed.jobs as { codebase: string; poc_job_id: string }[]).map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", "poc_1"]]);
        expect(posted[1]).toEqual(posted[0]);
        infos.length = 0;
        const found = await command("poc findings", { triage: triagePath });
        expect(readTriage(triagePath).findings.find((finding) => finding.finding_key === "issue-50")).toMatchObject({ selected: false });
        expect(found.printed.selection_changes).toEqual(["issue-50: a new candidate in alpha, whose PoC job is already sent, it is not selected"]);
        expect(infos).toContain("issue-50: a new candidate in alpha, whose PoC job is already sent, it is not selected");
      },
      { extraIssues: () => (opened ? [{ number: 50, title: "Second frame bug", body: issueBody(["alpha/src/lib.rs"]) }] : []) },
      503,
    );
  });

  test("a resend refused with 404 keeps its entry, a resend refused with 400 removes it", async () => {
    await withStubs(
      async ({ control }) => {
        const triagePath = await triaged("commands-resend-refused", ["issue-1"]);
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("stays pending");
        control.refuse = 404;
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("got status 404 and stays pending");
        expect(readTriage(triagePath).jobs.map((job) => [job.codebase, job.poc_job_id, Boolean(job.request)])).toEqual([["alpha", null, true]]);
        control.refuse = 400;
        await expect(command("poc start", { triage: triagePath, yes: true })).rejects.toThrow("refused");
        expect(readTriage(triagePath).jobs).toEqual([]);
      },
      {},
      503,
    );
  });

  test("a covered finding whose PoC comment went away is selected again as a fresh seed would", async () => {
    let marked = true;
    await withStubs(
      async () => {
        const triagePath = await triaged("commands-uncovered", ["issue-9"]);
        expect(readTriage(triagePath).findings.find((finding) => finding.finding_key === "issue-1")).toMatchObject({ existing_poc: [{ kind: "secstant_comment" }], selected: false });
        marked = false;
        infos.length = 0;
        const check = await command("poc triage check", {}, [triagePath]);
        expect(check.printed.selection_changes).toEqual(["issue-1: its existing PoC is gone, it is selected as a new candidate"]);
        expect((check.printed.problems as string[]).some((problem) => problem.includes("existing_poc does not match"))).toBe(false);
        const found = await command("poc findings", { triage: triagePath });
        expect(found.printed.selection_changes).toEqual(["issue-1: its existing PoC is gone, it is selected as a new candidate"]);
        expect(readTriage(triagePath).findings.find((finding) => finding.finding_key === "issue-1")).toMatchObject({ existing_poc: [], selected: true, regenerate: false });
      },
      { comments: (issue) => (marked && issue === 1 ? [`<!-- secstant-poc issue-1 ${"b".repeat(64)} -->\n## Verdict`] : []) },
    );
  });

  test("poc show names the creator by user id", async () => {
    await withStubs(async () => {
      const input = new CommandInput(["poc_old"], {});
      const context = new ServiceContext(input);
      const printed: string[] = [];
      spyOn(context, "print").mockImplementation((text: string) => void printed.push(text));
      await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc show")!.run(context, input);
      expect(printed.join("\n")).toContain("by usr_7");
      expect(printed.join("\n")).not.toContain("person@example.com");
    });
  });

  test("a triage file whose commit is not a 40-character SHA is refused", async () => {
    const dir = mkdtempSync(join(tmpdir(), "secstant-bad-commit-"));
    const triagePath = await newBatch(harness().deps, dir);
    const triage = JSON.parse(readFileSync(triagePath, "utf-8"));
    triage.codebases[0].commit_sha = "--output=/dev/null";
    writeFileSync(triagePath, JSON.stringify(triage));
    expect(() => readTriage(triagePath)).toThrow("codebases[0].commit_sha is not a 40-character commit SHA");
    rmSync(dir, { recursive: true, force: true });
  });

  test("a malformed finding is reported, not a crash", async () => {
    const dir = mkdtempSync(join(tmpdir(), "secstant-bad-"));
    const path = join(dir, "triage.json");
    const triage = { version: 1, min_severity: "medium", review_repo: { repository: "a/b", checkout: dir, ref: "main", commit_sha: "x" }, codebases: [], inputs: { issues: { state: "open", numbers: null, labels: [] }, scans: [] }, threat_model: { documents: [] }, selection: {}, findings: [{ finding_key: "issue-1", source: { kind: "issue" } }], jobs: [] };
    writeFileSync(path, JSON.stringify(triage));
    expect(() => readTriage(path)).toThrow("issue-1: open_questions is not a list");
    rmSync(dir, { recursive: true, force: true });
  });
});

describe("work files and start gates", () => {
  let own: ReviewCheckout;

  beforeAll(() => {
    own = reviewCheckout();
  });

  afterAll(() => {
    rmSync(own.root, { recursive: true, force: true });
  });

  async function startCommand(values: Record<string, string | boolean>) {
    const input = new CommandInput([], { json: true, ...values });
    const context = new ServiceContext(input);
    spyOn(context, "info").mockImplementation(() => undefined);
    const printed: unknown[] = [];
    spyOn(context, "printJson").mockImplementation((value) => void printed.push(value));
    await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc start")!.run(context, input);
    return printed[0] as Record<string, unknown>;
  }

  async function stubbed<T>(tools: ReturnType<typeof harness>, run: () => Promise<T>): Promise<T> {
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(tools.deps.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(tools.client);
    try {
      return await run();
    } finally {
      service.mockRestore();
      network.mockRestore();
    }
  }

  async function ready(dir: string, selected: string[], top = fixture.top): Promise<{ triagePath: string; tools: ReturnType<typeof harness> }> {
    const tools = harness();
    const report = await writeContext({ checkout: top, codebases: [], withScanGuidance: false, dir, confirm: { reviewRepo: true, codebases: true, threatModel: true } }, tools.deps);
    const gathered = await gather(report.triage_path, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    for (const finding of gathered.triage.findings) {
      if (finding.existing_poc.length > 0) continue;
      rate(finding);
      finding.selected = selected.includes(finding.finding_key);
      finding.open_questions = [];
    }
    writeTriage(report.triage_path, gathered.triage);
    return { triagePath: report.triage_path, tools };
  }

  test("poc start refuses a batch whose triage file is tracked by git, and sends nothing", async () => {
    const { triagePath, tools } = await ready(join(own.top, "secstant-poc", "zzzz-tracked"), ["issue-1"], own.top);
    const planned = await planJobs(triagePath, await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium", targetToken: null, fetch: tools.deps.fetch });
    const triage = readTriage(triagePath);
    triage.selection = { regenerate_existing_confirmed_by_user: false, list_confirmed_by_user: false };
    triage.jobs = [{ codebase: "alpha", poc_job_id: null, idempotency_key: planned[0].idempotency_key, request: { ...planned[0].request, target: { ...planned[0].request.target, access: { token: null } } }, confirmed_list_sha256: planned[0].confirmed_list_sha256 }];
    writeTriage(triagePath, triage);
    const git = (args: string[]) => spawnSync("git", ["-C", own.top, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { encoding: "utf-8" });
    expect(git(["add", "-f", "secstant-poc/zzzz-tracked/triage.json"]).status).toBe(0);
    expect(git(["commit", "-q", "-m", "tracked batch"]).status).toBe(0);
    const cwd = process.cwd();
    process.chdir(own.top);
    try {
      await stubbed(tools, async () => {
        await expect(startCommand({ yes: true })).rejects.toThrow("is tracked by git");
        await expect(startCommand({ triage: triagePath, yes: true })).rejects.toThrow("is tracked by git");
      });
    } finally {
      process.chdir(cwd);
    }
    expect(tools.posted).toEqual([]);
    expect(readTriage(triagePath).jobs[0].poc_job_id).toBeNull();
  });

  test("a batch made without --dir gets a work root that git ignores, and private modes", async () => {
    const tools = harness();
    const report = await writeContext({ checkout: own.top, codebases: [], withScanGuidance: false, confirm: { reviewRepo: true, codebases: true, threatModel: true } }, tools.deps);
    const root = join(realpathSync(own.top), "secstant-poc");
    expect(readFileSync(join(root, ".gitignore"), "utf-8")).toBe("*\n");
    expect(report.work_dir_ignored).toBe(true);
    const mode = (path: string) => statSync(path).mode & 0o777;
    expect(mode(root)).toBe(0o700);
    expect(mode(report.work_dir)).toBe(0o700);
    expect(mode(report.triage_path)).toBe(0o600);
    expect(mode(join(report.work_dir, "threat-model"))).toBe(0o700);
    expect(mode(join(report.work_dir, "threat-model", "impact.md"))).toBe(0o600);
  });

  test("fetchJobFiles refuses a pocs/<key> link and writes nothing through it", async () => {
    const work = mkdtempSync(join(tmpdir(), "poc-work-"));
    const elsewhere = mkdtempSync(join(tmpdir(), "poc-elsewhere-"));
    writeFileSync(join(elsewhere, "config"), "kept\n");
    mkdirSync(join(work, "pocs"));
    symlinkSync(elsewhere, join(work, "pocs", "issue-1"));
    const text = "PACKAGE=target_state\nTEST_TARGET=lib\n";
    const stub = {
      getPocJob: async () => ({ id: "poc_1", status: "completed", findings: [{ finding_key: "issue-1", status: "confirmed", files: ["config"] }] }),
      getPocFinding: async () => ({ status: "confirmed", files: [{ name: "config", text, sha256: createHash("sha256").update(text).digest("hex"), bytes: Buffer.byteLength(text) }] }),
    } as unknown as ServiceClient;
    try {
      await expect(fetchJobFiles(stub, "poc_1", work)).rejects.toThrow("is a symbolic link");
      expect(readFileSync(join(elsewhere, "config"), "utf-8")).toBe("kept\n");
    } finally {
      rmSync(work, { recursive: true, force: true });
      rmSync(elsewhere, { recursive: true, force: true });
    }
  });

  test("a triage file that is a link is refused on read and on write", async () => {
    const { triagePath } = await ready(join(fixture.root, "linked-triage"), ["issue-1"]);
    const elsewhere = join(fixture.root, "linked-triage-target.json");
    writeFileSync(elsewhere, readFileSync(triagePath));
    rmSync(triagePath);
    symlinkSync(elsewhere, triagePath);
    expect(() => readTriage(triagePath)).toThrow("is a symbolic link");
    const triage = JSON.parse(readFileSync(elsewhere, "utf-8")) as TriageFile;
    expect(() => writeTriage(triagePath, triage)).toThrow("is a symbolic link");
  });

  test("poc context on a directory of another review repository drops its findings", async () => {
    const { triagePath, tools } = await ready(join(fixture.root, "other-review"), ["issue-1"]);
    expect(readTriage(triagePath).findings.length).toBeGreaterThan(0);
    const raw = JSON.parse(readFileSync(triagePath, "utf-8"));
    raw.review_repo.repository = "example/other";
    writeFileSync(triagePath, JSON.stringify(raw));
    await writeContext({ checkout: fixture.top, codebases: [], withScanGuidance: false, dir: join(fixture.root, "other-review"), confirm: { reviewRepo: true, codebases: true, threatModel: true } }, tools.deps);
    expect(readTriage(triagePath).findings).toEqual([]);
  });

  test("a job id that is not a PoC job ID is refused and the request stays pending", async () => {
    const { triagePath, tools } = await ready(join(fixture.root, "bad-job-id"), ["issue-1"]);
    tools.control.jobId = "../../outside";
    await stubbed(tools, async () => {
      await expect(startCommand({ triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow("which is not a PoC job ID");
    });
    expect(readTriage(triagePath).jobs.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", null]]);
    const raw = JSON.parse(readFileSync(triagePath, "utf-8"));
    raw.jobs[0].poc_job_id = "../../outside";
    writeFileSync(triagePath, JSON.stringify(raw));
    expect(() => readTriage(triagePath)).toThrow("jobs[0].poc_job_id is neither null nor a PoC job ID");
  });

  test("poc start holds a lock on the batch, and replaces a lock whose process is gone", async () => {
    const { triagePath, tools } = await ready(join(fixture.root, "locked"), ["issue-1"]);
    const lock = join(triagePath, "..", "start.lock");
    writeFileSync(lock, `${process.pid}\n`);
    await stubbed(tools, async () => {
      await expect(startCommand({ triage: triagePath, yes: true, token: TARGET_TOKEN })).rejects.toThrow(`already running on this batch in process ${process.pid}`);
      expect(tools.posted).toEqual([]);
      const gone = spawnSync("true").pid;
      writeFileSync(lock, `${gone}\n`);
      await startCommand({ triage: triagePath, yes: true, token: TARGET_TOKEN });
    });
    expect(tools.posted).toHaveLength(1);
    expect(existsSync(lock)).toBe(false);
  });

  test("a testing configuration must be a regular .md file of valid UTF-8 within 256 KiB, and shows its real path", async () => {
    const tools = harness();
    const files = mkdtempSync(join(tmpdir(), "poc-testing-"));
    const context = (path: string, name: string) =>
      writeContext({ checkout: fixture.top, codebases: [], withScanGuidance: false, dir: join(fixture.root, `testing-${name}`), testingConfiguration: path, confirm: { reviewRepo: true, codebases: true, threatModel: true } }, tools.deps);
    try {
      const secret = join(files, "credentials");
      writeFileSync(secret, "SECRET\n");
      const link = join(files, "link.md");
      symlinkSync(secret, link);
      await expect(context(link, "link")).rejects.toThrow("is a symbolic link");
      expect(existsSync(join(fixture.root, "testing-link", "threat-model", "testing-configuration.md"))).toBe(false);
      await expect(context(secret, "plain")).rejects.toThrow("is not a .md file");
      writeFileSync(join(files, "big.md"), "a".repeat(256 * 1024 + 1));
      await expect(context(join(files, "big.md"), "big")).rejects.toThrow("more than 262144");
      writeFileSync(join(files, "binary.md"), Buffer.from([0x23, 0x20, 0xff, 0xfe]));
      await expect(context(join(files, "binary.md"), "binary")).rejects.toThrow("is not valid UTF-8");
      mkdirSync(join(files, "real"));
      writeFileSync(join(files, "real", "testing.md"), "# Testing\n");
      symlinkSync(join(files, "real"), join(files, "via"));
      const report = await context(join(files, "via", "testing.md"), "via");
      expect(report.documents.find((document) => document.name === "testing-configuration.md")!.source).toBe(realpathSync(join(files, "real", "testing.md")));
    } finally {
      rmSync(files, { recursive: true, force: true });
    }
  });

  test("a testing configuration is refused when the review repository has its own", async () => {
    const tools = harness();
    mkdirSync(join(own.top, "docs"), { recursive: true });
    writeFileSync(join(own.top, "docs", "testing-configuration.md"), "# Testing\n");
    const git = (args: string[]) => spawnSync("git", ["-C", own.top, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { encoding: "utf-8" });
    expect(git(["add", "docs/testing-configuration.md"]).status).toBe(0);
    expect(git(["commit", "-q", "-m", "testing configuration"]).status).toBe(0);
    const given = join(own.root, "given.md");
    writeFileSync(given, "# Given\n");
    await expect(
      writeContext({ checkout: own.top, codebases: [], withScanGuidance: false, dir: join(own.root, "with-testing"), testingConfiguration: given, confirm: { reviewRepo: true, codebases: true, threatModel: true } }, tools.deps),
    ).rejects.toThrow("leave the testing configuration option out");
  });
});

describe("terminal confirmations and the batch lock", () => {
  async function unconfirmed(dir: string): Promise<{ triagePath: string; tools: ReturnType<typeof harness> }> {
    const tools = harness();
    const report = await writeContext({ checkout: fixture.top, codebases: [], withScanGuidance: false, dir, confirm: { reviewRepo: false, codebases: false, threatModel: false } }, tools.deps);
    const gathered = await gather(report.triage_path, tools.deps, { includeCovered: false });
    seedFindings(gathered);
    for (const finding of gathered.triage.findings) {
      if (finding.existing_poc.length > 0) continue;
      rate(finding);
      finding.selected = finding.finding_key === "issue-1";
      finding.open_questions = [];
    }
    writeTriage(report.triage_path, gathered.triage);
    return { triagePath: report.triage_path, tools };
  }

  async function start(tools: ReturnType<typeof harness>, values: Record<string, string | boolean>, answers: string[] | null) {
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(tools.deps.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(tools.client);
    const interactive = spyOn(terminal, "interactive").mockImplementation(() => answers !== null);
    const questions: string[] = [];
    const ask = spyOn(terminal, "ask").mockImplementation(async (_context, question) => {
      questions.push(question);
      return answers!.shift() ?? "";
    });
    const input = new CommandInput([], { ...values, triage: values.triage as string });
    const context = new ServiceContext(input);
    const printed: string[] = [];
    spyOn(context, "print").mockImplementation((text: string) => void printed.push(text));
    spyOn(context, "info").mockImplementation(() => undefined);
    spyOn(context, "output").mockImplementation(() => undefined);
    try {
      let error: unknown = null;
      try {
        await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc start")!.run(context, input);
      } catch (caught) {
        error = caught;
      }
      return { error: error as { code?: string; message: string } | null, questions, printed };
    } finally {
      ask.mockRestore();
      interactive.mockRestore();
      service.mockRestore();
      network.mockRestore();
    }
  }

  test("outside a terminal, --yes does not answer the input confirmations and nothing starts", async () => {
    const { triagePath, tools } = await unconfirmed(join(fixture.root, "terminal-yes"));
    const run = await start(tools, { triage: triagePath, yes: true, token: TARGET_TOKEN }, null);
    expect(run.error?.code).toBe("triage_incomplete");
    expect(run.error?.message).toContain("the review repository is not confirmed by the user");
    expect(run.error?.message).toContain("Run poc start in a terminal to confirm the review repository, the codebases and the threat model");
    expect(tools.posted).toEqual([]);
  });

  test("in a terminal, poc start asks the input confirmations with each source path and the batch path before the list", async () => {
    const { triagePath, tools } = await unconfirmed(join(fixture.root, "terminal-asks"));
    const run = await start(tools, { triage: triagePath, token: TARGET_TOKEN }, ["y", "y", "", "y"]);
    expect(run.error).toBeNull();
    expect(run.questions[0]).toStartWith("Use the review repository example/review at main");
    expect(run.questions[1]).toStartWith("Use these files as the threat model of the PoC batch?");
    expect(run.questions.at(-1)).toStartWith("Generate these PoCs?");
    const text = run.printed.join("\n");
    expect(text).toContain(`Batch: ${join(fixture.root, "terminal-asks")}`);
    expect(text).toContain("trust-boundaries.md  (docs/trust-boundaries.md)");
    expect(text).toContain("alpha  example/alpha @ ");
    expect(tools.posted).toHaveLength(1);
    const triage = readTriage(triagePath);
    expect([triage.review_repo.confirmed_by_user, triage.threat_model.confirmed_by_user]).toEqual([true, true]);
  });

  test("in a terminal with --yes, a declined input confirmation still stops the start", async () => {
    const { triagePath, tools } = await unconfirmed(join(fixture.root, "terminal-declined"));
    const run = await start(tools, { triage: triagePath, yes: true, token: TARGET_TOKEN }, ["n", "y"]);
    expect(run.questions).toHaveLength(2);
    expect(run.error?.code).toBe("triage_incomplete");
    expect(run.error?.message).toContain("the review repository is not confirmed by the user");
    expect(tools.posted).toEqual([]);
  });

  test("a batch tracked as Triage.json is refused", async () => {
    const own = reviewCheckout();
    try {
      const tools = harness();
      const dir = join(own.top, "secstant-poc", "zzzz-tracked");
      const report = await writeContext({ checkout: own.top, codebases: [], withScanGuidance: false, dir, confirm: { reviewRepo: true, codebases: true, threatModel: true } }, tools.deps);
      spawnSync("mv", [report.triage_path, join(dir, "Triage.tmp")]);
      spawnSync("mv", [join(dir, "Triage.tmp"), join(dir, "Triage.json")]);
      const git = (args: string[]) => spawnSync("git", ["-C", own.top, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { encoding: "utf-8" });
      expect(git(["add", "-f", "secstant-poc/zzzz-tracked/Triage.json"]).status).toBe(0);
      expect(git(["commit", "-q", "-m", "tracked batch"]).status).toBe(0);
      const run = await start(tools, { triage: join(dir, "triage.json"), yes: true }, null);
      expect(run.error?.code).toBe("triage_tracked");
      expect(tools.posted).toEqual([]);
    } finally {
      rmSync(own.root, { recursive: true, force: true });
    }
  });

  test("a lock held by another live process is refused and left in place", () => {
    const dir = mkdtempSync(join(tmpdir(), "poc-lock-"));
    try {
      const lock = join(dir, "start.lock");
      writeFileSync(lock, `${process.ppid}\n`);
      expect(() => workLock(dir, lock, "poc start")).toThrow(`already running on this batch in process ${process.ppid}`);
      expect(readFileSync(lock, "utf-8")).toBe(`${process.ppid}\n`);
      writeFileSync(lock, "");
      expect(() => workLock(dir, lock, "poc start")).toThrow("names no process");
      rmSync(lock);
      const release = workLock(dir, lock, "poc start");
      writeFileSync(lock, `${process.ppid}\n`);
      release();
      expect(readFileSync(lock, "utf-8")).toBe(`${process.ppid}\n`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("two processes racing for the lock: one holds it and the other is refused", async () => {
    const dir = mkdtempSync(join(tmpdir(), "poc-race-"));
    try {
      const script = join(dir, "take.ts");
      writeFileSync(
        script,
        [
          `import { workLock } from ${JSON.stringify(join(import.meta.dir, "..", "src", "service", "work-files.ts"))};`,
          "const [root, path] = process.argv.slice(2);",
          "while (Date.now() < Number(process.env.START_AT)) await Bun.sleep(1);",
          "try {",
          "  const release = workLock(root, path, 'race');",
          "  await Bun.sleep(1500);",
          "  release();",
          "  console.log('held');",
          "} catch (error) {",
          "  console.log((error as { code?: string }).code);",
          "}",
        ].join("\n"),
      );
      const lock = join(dir, "start.lock");
      const startAt = String(Date.now() + 1000);
      const run = () => Bun.spawn([process.execPath, script, dir, lock], { env: { ...process.env, START_AT: startAt }, stdout: "pipe", stderr: "pipe" });
      const children = [run(), run()];
      const outputs = await Promise.all(children.map(async (child) => (await new Response(child.stdout).text()).trim()));
      expect(outputs.sort()).toEqual(["batch_locked", "held"]);
      expect(existsSync(lock)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
