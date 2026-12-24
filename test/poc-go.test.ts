import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CommandInput } from "../src/kernel/framework";
import { HttpTransport } from "../src/kernel/http";
import { ServiceClient, type PocJobRequest } from "../src/service/api";
import { customerGroup } from "../src/service/commands";
import { ServiceContext } from "../src/service/context";
import { gather, notReadyCode, planJobs, seedFindings, submitJobs, triageProblems, writeContext } from "../src/service/poc";
import { draftIssues, parsePoc, reproduceCommand } from "../src/service/poc-issues";
import { findingLanguage } from "../src/service/poc-sources";
import { readTriage, writeTriage } from "../src/service/poc-triage";
import { REVIEW_TOKEN, TARGET_TOKEN, githubAndService, issueBody, reviewCheckout, type ReviewCheckout } from "./fixtures/review-checkout";
import served from "./fixtures/poc-results-patch-v2.json";

const SERVICE = "https://service.invalid";
const configHome = mkdtempSync(join(tmpdir(), "secstant-poc-go-config-"));
const settings = { XDG_CONFIG_HOME: configHome, SECSTANT_CREDENTIALS_STORE: "file", SECSTANT_REVIEW_GITHUB_TOKEN: REVIEW_TOKEN };
const previous = Object.keys(settings).map((name) => [name, process.env[name]] as const);
let fixture: ReviewCheckout;

beforeAll(() => {
  Object.assign(process.env, settings);
  fixture = reviewCheckout();
});

afterAll(() => {
  for (const [name, value] of previous) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  rmSync(configHome, { recursive: true, force: true });
  rmSync(fixture.root, { recursive: true, force: true });
});

const GO_ISSUES = [
  { number: 20, title: "Go in alpha", body: issueBody(["alpha/node/a.go", "alpha/go.mod"]) },
  { number: 21, title: "Go in beta", body: issueBody(["beta/node/b.go"]) },
  { number: 22, title: "Rust and Go in alpha", body: issueBody(["alpha/src/lib.rs", "alpha/node/a.go"]) },
  { number: 23, title: "A manifest in alpha", body: issueBody(["alpha/Cargo.toml"]) },
  { number: 24, title: "Go in alpha with a Rust reference in beta", body: issueBody(["alpha/node/a.go", "alpha/node/c.go", "beta/src/main.rs"]) },
];

const OLD_FORMAT_REFUSAL = { error: { code: "invalid_request", message: "format must be one of rust-patch-v1", details: { field: "format" } } };

function harness() {
  const posted: { raw: string; body: PocJobRequest; key: string | null }[] = [];
  const control: { answer: ((body: PocJobRequest) => Response | null) | null; read: ((path: string) => unknown) | null } = { answer: null, read: null };
  const stub = githubAndService(
    SERVICE,
    (url, init) => {
      if ((init?.method ?? "GET") === "GET" && control.read) return Response.json(control.read(url.pathname));
      if (url.pathname !== "/portal/v1/poc/jobs" || init?.method !== "POST") throw new Error(`Unexpected service request: ${url.href}`);
      const raw = String(init.body);
      const body = JSON.parse(raw) as PocJobRequest;
      posted.push({ raw, body, key: new Headers(init.headers).get("Idempotency-Key") });
      return control.answer?.(body) ?? Response.json({ id: `poc_${posted.length}`, status: "pending", finding_count: body.findings.length, instances: 1, replayed: false }, { status: 202 });
    },
    { extraIssues: () => GO_ISSUES },
  );
  const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
  return { deps: { fetch: stub.fetch, service: async () => client }, client, posted, control };
}

type Harness = ReturnType<typeof harness>;

const oldService = (body: PocJobRequest) => (body.format === "patch-v2" ? Response.json(OLD_FORMAT_REFUSAL, { status: 400 }) : null);

async function triaged(tools: Harness, name: string, selected: string[]): Promise<string> {
  const { triage_path } = await writeContext(
    { checkout: fixture.top, codebases: [], withScanGuidance: false, dir: join(fixture.root, name), confirm: { reviewRepo: true, codebases: true, threatModel: true } },
    tools.deps,
  );
  const gathered = await gather(triage_path, tools.deps, { includeCovered: false });
  seedFindings(gathered);
  gathered.triage.selection = { regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true };
  for (const finding of gathered.triage.findings) {
    if (finding.existing_poc.length > 0) continue;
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
      open_questions: [],
      selected: selected.includes(finding.finding_key),
    });
  }
  writeTriage(triage_path, gathered.triage);
  return triage_path;
}

const plan = async (tools: Harness, triagePath: string) =>
  planJobs(triagePath, await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: tools.deps.fetch });
const start = async (tools: Harness, triagePath: string) => submitJobs(triagePath, await plan(tools, triagePath), tools.client);
const sent = (body: PocJobRequest) => [body.target.label, body.format, body.findings.map((finding) => [finding.finding_key, finding.language])];
const lost = () => Response.json({ error: { code: "portal_unavailable", message: "down" } }, { status: 503 });

async function startCommand(tools: Harness, triagePath: string) {
  const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(tools.deps.fetch, { preconnect: fetch.preconnect }));
  const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(tools.client);
  try {
    const input = new CommandInput([], { json: true, triage: triagePath, yes: true, token: TARGET_TOKEN });
    const context = new ServiceContext(input);
    spyOn(context, "info").mockImplementation(() => undefined);
    spyOn(context, "printJson").mockImplementation(() => undefined);
    return await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc start")!.run(context, input);
  } finally {
    service.mockRestore();
    network.mockRestore();
  }
}

describe("the format of a PoC job", () => {
  test("a service without patch-v2 gets an all-Rust job as the request of the current release, byte for byte and under the same key", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "golden", ["issue-1", "issue-2"]);
    tools.control.answer = oldService;
    const results = await start(tools, triagePath);
    expect(results.map((result) => [result.codebase, result.poc_job_id, result.resent])).toEqual([["alpha", "poc_2", false]]);
    const golden = readFileSync(join(import.meta.dir, "fixtures/poc-rust-request.json"), "utf-8")
      .replaceAll("$ALPHA_COMMIT", fixture.commits.alpha)
      .replaceAll("$REVIEW_COMMIT", readTriage(triagePath).review_repo.commit_sha);
    const language = (finding: object) => { const { finding_key, ...rest } = finding as { finding_key: string }; return { finding_key, language: "rust", ...rest }; };
    const body = JSON.parse(golden);
    expect(tools.posted.map((entry) => entry.raw)).toEqual([JSON.stringify({ ...body, format: "patch-v2", findings: body.findings.map(language) }), golden]);
    expect(tools.posted[1].key).toBe(tools.posted[0].key);
    const [job] = readTriage(triagePath).jobs;
    expect([job.poc_job_id, job.idempotency_key, job.request.format]).toEqual(["poc_2", tools.posted[0].key!, "rust-patch-v1"]);
    await start(tools, triagePath);
    expect(tools.posted).toHaveLength(2);
  });

  test("every job is patch-v2 with a language on every finding", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "mixed", ["issue-1", "issue-20", "issue-9"]);
    await start(tools, triagePath);
    expect(tools.posted.map((entry) => sent(entry.body))).toEqual([
      ["alpha", "patch-v2", [["issue-1", "rust"], ["issue-20", "go"]]],
      ["beta", "patch-v2", [["issue-9", "rust"]]],
    ]);
    expect(Object.keys(tools.posted[0].body.findings[1]).slice(0, 2)).toEqual(["finding_key", "language"]);
    expect(readTriage(triagePath).jobs.map((job) => job.poc_job_id)).toEqual(["poc_1", "poc_2"]);
  });

  test("an all-Go job is patch-v2", async () => {
    const tools = harness();
    await start(tools, await triaged(tools, "go", ["issue-21"]));
    expect(tools.posted.map((entry) => sent(entry.body))).toEqual([["beta", "patch-v2", [["issue-21", "go"]]]]);
  });

  test("a reference outside the target does not set the language", async () => {
    const tools = harness();
    await start(tools, await triaged(tools, "outside", ["issue-24"]));
    expect(sent(tools.posted[0].body)).toEqual(["alpha", "patch-v2", [["issue-24", "go"]]]);
    const reference = (file: string, in_target: boolean) => ({ file, symbol: null, line: null, snippet: null, in_target });
    expect(findingLanguage([reference("a.go", false), reference("b.rs", true)])).toBe("rust");
    expect(findingLanguage([reference("a.go", false), reference("README.md", true)])).toBeNull();
    expect(findingLanguage([reference("a.go", true), reference("b.rs", true)])).toBe("both");
    expect(findingLanguage([reference("src/go", true), reference("a.go.txt", true), reference("rs", true)])).toBeNull();
  });

  test("a finding with files of neither or both languages is refused with poc_language_unclear and nothing is sent", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "unclear", ["issue-1", "issue-22", "issue-23"]);
    const { blocking } = triageProblems(await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium" });
    expect(blocking).toEqual([
      "issue-22: poc_language_unclear, its code references in the codebase name both .rs and .go files (src/lib.rs, node/a.go). An issue can name files of one language in its Assets. Otherwise set selected false",
      "issue-23: poc_language_unclear, its code references in the codebase name no .rs, .go, .ts, .tsx, .mts, .cts, .py or .sol file (Cargo.toml). An issue can name files of one language in its Assets. Otherwise set selected false",
    ]);
    await expect(plan(tools, triagePath)).rejects.toMatchObject({ code: "poc_language_unclear", fields: { problems: blocking } });
    await expect(startCommand(tools, triagePath)).rejects.toMatchObject({ code: "poc_language_unclear" });
    expect(notReadyCode(["issue-1: not triaged", ...blocking])).toBe("poc_language_unclear");
    expect(notReadyCode(["issue-1: not triaged"])).toBe("triage_incomplete");
    expect(tools.posted).toEqual([]);
    expect(readTriage(triagePath).jobs).toEqual([]);
  });
});

describe("resuming a pending job", () => {
  test("a mixed job is sent again unchanged under its key", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "resume-mixed", ["issue-1", "issue-20"]);
    tools.control.answer = lost;
    await expect(start(tools, triagePath)).rejects.toThrow("stays pending");
    expect(readTriage(triagePath).jobs[0].request).toEqual(tools.posted[0].body);
    tools.control.answer = null;
    await startCommand(tools, triagePath);
    expect(tools.posted).toHaveLength(2);
    expect(tools.posted[1]).toEqual(tools.posted[0]);
    expect(readTriage(triagePath).jobs[0].poc_job_id).toBe("poc_2");
  });

  test("a rust-patch-v1 job the current release stored for Go, mixed and unclear findings is sent again unchanged", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "resume-v1", ["issue-20"]);
    tools.control.answer = lost;
    await expect(start(tools, triagePath)).rejects.toThrow("stays pending");
    const template = readTriage(triagePath).jobs[0];
    const file = JSON.parse(readFileSync(triagePath, "utf-8"));
    const selected = ["issue-1", "issue-20", "issue-22", "issue-23"];
    for (const finding of file.findings) finding.selected = selected.includes(finding.finding_key);
    const candidates = new Map((await gather(triagePath, tools.deps, { includeCovered: false })).candidates.map((candidate) => [candidate.finding_key, candidate]));
    const findings = selected.map((finding_key) => {
      const { source, title, body, code_references, details } = candidates.get(finding_key)!;
      return { finding_key, source, title, body, code_references, details, triage: template.request.findings[0].triage };
    });
    file.jobs[0].request = { ...template.request, format: "rust-patch-v1", findings };
    writeFileSync(triagePath, JSON.stringify(file));
    tools.control.answer = null;
    await startCommand(tools, triagePath);
    expect(tools.posted.at(-1)!.raw).toBe(JSON.stringify(file.jobs[0].request));
    expect(tools.posted.at(-1)!.key).toBe(template.idempotency_key);
    expect(readTriage(triagePath).jobs[0].poc_job_id).toBe("poc_2");
  });

  test("a stored request whose languages do not fit its format is refused", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "resume-shape", ["issue-1", "issue-20"]);
    await start(tools, triagePath);
    const stored = readFileSync(triagePath, "utf-8");
    for (const [from, to] of [['"language": "go"', '"language": "c"'], ['"format": "patch-v2"', '"format": "rust-patch-v1"'], ['"format": "patch-v2"', '"format": "patch-v3"']]) {
      expect(stored).toContain(from);
      writeFileSync(triagePath, stored.replace(from, to));
      expect(() => readTriage(triagePath)).toThrow("jobs[0].request is not a PoC job request for alpha");
    }
  });
});

describe("a service without patch-v2", () => {
  test("the user is told, nothing is charged, no job stays pending and the Rust codebase keeps its job", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-service", ["issue-1", "issue-21"]);
    tools.control.answer = oldService;
    const error = await startCommand(tools, triagePath).then(() => null, (thrown: Error) => thrown);
    expect(error).toMatchObject({ code: "poc_format_unsupported", status: 400, fields: { started: [{ codebase: "alpha", poc_job_id: "poc_2" }] } });
    expect(error!.message).toContain("the service does not accept Go findings yet, it refused the request of beta with the Go findings issue-21. No job was started for beta and nothing was charged");
    expect(error!.message).toContain("already started: alpha as poc_2");
    expect(readTriage(triagePath).jobs.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", "poc_2"]]);
  });

  test("a mixed job is refused whole and never sent as rust-patch-v1", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-service-mixed", ["issue-1", "issue-20"]);
    tools.control.answer = oldService;
    await expect(start(tools, triagePath)).rejects.toMatchObject({ code: "poc_format_unsupported" });
    expect(tools.posted.map((entry) => entry.body.format)).toEqual(["patch-v2"]);
    expect(readTriage(triagePath).jobs).toEqual([]);
  });

  test("a lost answer to the second send leaves the rust-patch-v1 request pending, and the next start sends only that under the same key", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-service-lost", ["issue-1"]);
    tools.control.answer = (body) => oldService(body) ?? lost();
    await expect(start(tools, triagePath)).rejects.toThrow("stays pending");
    const [pending] = readTriage(triagePath).jobs;
    expect([pending.poc_job_id, pending.request.format]).toEqual([null, "rust-patch-v1"]);
    tools.control.answer = null;
    const results = await start(tools, triagePath);
    expect(results.map((result) => result.resent)).toEqual([true]);
    expect(tools.posted.map((entry) => entry.body.format)).toEqual(["patch-v2", "rust-patch-v1", "rust-patch-v1"]);
    expect(tools.posted[2]).toEqual(tools.posted[1]);
    expect(new Set(tools.posted.map((entry) => entry.key)).size).toBe(1);
  });

  test("a job an earlier patch-v2 send created is not created again, and is found when the service takes patch-v2 again", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "rolled-back", ["issue-1"]);
    const held = new Map<string | null, string>();
    let takesV2 = true;
    let answers = false;
    tools.control.answer = (body) => {
      const { key, raw } = tools.posted.at(-1)!;
      if (!takesV2 && body.format === "patch-v2") return oldService(body);
      if (held.has(key) && held.get(key) !== raw) return Response.json({ error: { code: "idempotency_conflict", message: "used" } }, { status: 409 });
      const replayed = held.has(key);
      held.set(key, raw);
      return answers ? Response.json({ id: "poc_9", status: "pending", finding_count: 1, instances: 1, replayed }, { status: 202 }) : lost();
    };
    await expect(start(tools, triagePath)).rejects.toThrow("stays pending");
    takesV2 = false;
    answers = true;
    await expect(start(tools, triagePath)).rejects.toThrow("the service holds another request under the idempotency key");
    expect(readTriage(triagePath).jobs[0].request).toEqual(tools.posted[0].body);
    takesV2 = true;
    expect((await start(tools, triagePath)).map((result) => [result.poc_job_id, result.replayed])).toEqual([["poc_9", true]]);
    expect(held.size).toBe(1);
  });

  test("another refused field keeps the service's own message", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "other-field", ["issue-21"]);
    tools.control.answer = () => Response.json({ error: { code: "invalid_request", message: "bad title", details: { field: "findings[0].title" } } }, { status: 400 });
    await expect(startCommand(tools, triagePath)).rejects.toThrow("bad title");
    expect(readTriage(triagePath).jobs).toEqual([]);
  });

  test("a pending Go request stays pending under its key when the service refuses its format, as an earlier send may have started a job", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-service-resend", ["issue-21"]);
    tools.control.answer = lost;
    await expect(start(tools, triagePath)).rejects.toThrow("stays pending");
    tools.control.answer = () => Response.json(OLD_FORMAT_REFUSAL, { status: 400 });
    const refusal = await start(tools, triagePath).then(() => null, (thrown: Error) => thrown);
    expect(refusal).toMatchObject({ code: "poc_format_unsupported" });
    expect(refusal!.message).toContain("An earlier send may have started a job, so the request stays pending");
    expect(refusal!.message).toContain("check secstant poc list --repository example/beta for its job, then run secstant poc start --abandon beta");
    expect(refusal!.message).not.toContain("nothing was charged");
    tools.control.answer = null;
    await start(tools, triagePath);
    expect(tools.posted[2]).toEqual(tools.posted[0]);
    expect(readTriage(triagePath).jobs[0].poc_job_id).toBe("poc_3");
  });
});

describe("a PoC result", () => {
  const go = served["issue-7"];
  const rust = served["issue-35"];

  test("the results the API serves for Go and Rust are accepted, and give their commands", () => {
    const parsed = [parsePoc(go, "issue-7", "go"), parsePoc(rust, "issue-35", "rust")];
    expect(parsed).toEqual([go, rust] as unknown as typeof parsed);
    expect(parsed.map((poc) => (typeof poc === "string" ? poc : reproduceCommand(poc)))).toEqual([
      "go test -count=1 -timeout=0 -vet=off -v -run '^TestPoc_issue_7$' -race ./node/blockchain",
      "cargo nextest run -p target_state --lib -E 'test(poc_issue_35)' --no-fail-fast --no-tests=fail --no-capture",
    ]);
  });

  test("an environment_note on a Rust or Go result is refused as an unknown field", () => {
    const note = "npm installed without the frozen lock in root ., because package-lock.json is out of date with package.json.";
    expect(parsePoc({ ...rust, environment_note: note }, "issue-35", "rust")).toBe("the service result has poc.environment_note, which is not a field of a rust finding");
    expect(parsePoc({ ...go, environment_note: note }, "issue-7", "go")).toBe("the service result has poc.environment_note, which is not a field of a go finding");
  });

  test("a missing field, a field of the other language and a wrong language are refused by name", () => {
    for (const field of ["module_dir", "package", "test_filter", "go_flags", "pinned_exit", "fixed_exit", "language"]) {
      const { [field]: _removed, ...rest } = go as Record<string, unknown>;
      expect(parsePoc(rest, "issue-7", "go")).toBe(`the service result has no poc.${field}`);
      if (field !== "language") expect(parsePoc({ ...go, [field]: null }, "issue-7", "go")).toBe(`the service result has no poc.${field}`);
    }
    expect(parsePoc({ ...go, cargo_flags: "" }, "issue-7", "go")).toBe("the service result has poc.cargo_flags, which is not a field of a go finding");
    expect(parsePoc(go, "issue-7", "rust")).toBe('the service result has poc.language "go" for a rust finding');
    const { language: _language, ...old } = rust;
    expect(parsePoc(old, "issue-35", undefined)).toEqual(old);
    expect(parsePoc({ ...old, go_flags: "" }, "issue-35", undefined)).toBe("the service result has poc.go_flags, which is not a field of a rust finding");
    expect(parsePoc(go, "issue-7", undefined)).toBe('the service result has poc.language "go" for a rust finding');
  });

  test("a patch-v2 Rust result may name its module directory, and a rust-patch-v1 result may not", () => {
    const command = "cargo nextest run -p target_state --lib -E 'test(poc_issue_35)' --no-fail-fast --no-tests=fail --no-capture";
    const { language: _language, ...v1 } = rust;
    const printed = (value: object, language: "rust" | undefined) => {
      const poc = parsePoc(value, "issue-35", language);
      return typeof poc === "string" ? poc : reproduceCommand(poc);
    };
    expect(printed(v1, undefined)).toBe(command);
    expect(printed({ ...v1, module_dir: "crates/node" }, undefined)).toBe("the service result has poc.module_dir, which is not a field of a rust-patch-v1 finding");
    const print = (extra: object) => printed({ ...rust, ...extra }, "rust");
    expect(print({})).toBe(command);
    expect(print({ module_dir: "." })).toBe(`cd . && ${command}`);
    expect(print({ module_dir: "crates/node" })).toBe(`cd crates/node && ${command}`);
    expect(print({ module_dir: "-dash" })).toBe(`cd ./-dash && ${command}`);
    expect(print({ module_dir: "a'b;touch hit $(touch hit)" })).toBe(`cd 'a'\\''b;touch hit $(touch hit)' && ${command}`);
    for (const module_dir of ["/abs", "..", "a/../../b"]) {
      expect(print({ module_dir })).toBe("the service result is refused, poc.module_dir is not a relative path inside the repository");
    }
    expect(print({ module_dir: "a\nb" })).toBe("the service result is refused, poc.module_dir holds a control character");
    for (const module_dir of ["", null]) expect(print({ module_dir })).toBe("the service result has no poc.module_dir");
  });

  test("Go values outside the contract are refused by name", () => {
    for (const [field, values] of Object.entries({
      module_dir: ["/abs", "..", "a/../../b", "a\nb"],
      package: ["node/a", "-exec=sh", "./...", "./../x", "./a\u001b[0m"],
      test_filter: ["^TestPoc_issue_8$", "TestPoc_issue_7", "^TestPoc_issue_7$|^TestX$"],
      go_flags: ["-exec=sh", "-toolexec=sh", "-race -run=x", "-tags=", "-tags=a -o=x", "-tags=a\u001b"],
    })) {
      for (const value of values) {
        const problem = parsePoc({ ...go, [field]: value }, "issue-7", "go");
        expect(problem).toStartWith(`the service result is refused, poc.${field} `);
      }
    }
  });

  test("every value reaches go as one argument when a shell runs the printed command", () => {
    const root = mkdtempSync(join(tmpdir(), "secstant-go-command-"));
    try {
      const bin = join(root, "bin");
      mkdirSync(bin);
      writeFileSync(join(bin, "go"), '#!/bin/sh\npwd\nfor arg in "$@"; do printf "%s\\n" "$arg"; done\n');
      chmodSync(join(bin, "go"), 0o755);
      for (const directory of ["mod", "-dash", "with space", "a'b;touch hit", "$(touch hit)"]) {
        mkdirSync(join(root, "work", directory), { recursive: true });
        const poc = parsePoc({ ...go, module_dir: directory, package: "./p q/$(touch hit)`touch hit`'", go_flags: "-tags=a;b,$(touch${IFS}hit) -race" }, "issue-7", "go");
        if (typeof poc === "string") throw new Error(poc);
        const run = spawnSync("sh", ["-c", reproduceCommand(poc)], { cwd: join(root, "work"), encoding: "utf-8", env: { PATH: `${bin}:/usr/bin:/bin` } });
        const [cwd, ...args] = run.stdout.trimEnd().split("\n");
        expect(cwd).toEndWith(`/work/${directory}`);
        expect(args).toEqual(["test", "-count=1", "-timeout=0", "-vet=off", "-v", "-run", "^TestPoc_issue_7$", "-tags=a;b,$(touch${IFS}hit)", "-race", "./p q/$(touch hit)`touch hit`'"]);
      }
      expect(spawnSync("find", [root, "-name", "hit"], { encoding: "utf-8" }).stdout).toBe("");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("a mixed job drafts each finding with its own command, and refuses a result in the other language", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "drafts", ["issue-1", "issue-20", "issue-24"]);
    await start(tools, triagePath);
    const goResult = (key: string) => ({ ...go, module_dir: "sub/mod", test_filter: `^TestPoc_${key.replace("-", "_")}$` });
    const pocs: Record<string, unknown> = { "issue-1": { ...rust, module_dir: "crates/node", test_filter: "test(poc_issue_1)" }, "issue-20": goResult("issue-20"), "issue-24": rust };
    const files = ["test.patch", "fix.patch"].map((name) => ({ name, text: `${name}\n`, sha256: createHash("sha256").update(`${name}\n`).digest("hex"), bytes: name.length + 1 }));
    const findings = Object.keys(pocs).map((key) => ({
      finding_key: key,
      source: { kind: "issue", repository: "example/review", number: Number(key.slice(6)) },
      title: "t",
      status: "confirmed",
      severity: "high",
      verdict_reason: null,
      error: null,
      files: files.map((file) => file.name),
    }));
    tools.control.read = (path) => {
      const key = /\/findings\/([^/]+)$/.exec(path)?.[1];
      if (!key) return { id: "poc_1", status: "completed", format: "patch-v2", target: { repository: "example/alpha", commit_sha: fixture.commits.alpha }, counts: {}, findings };
      const text = { title: null, summary: null, trigger: "A peer sends a frame.", impact: null, root_cause: null, poc_description: "The test sends the frame.", fix_description: "Check the length." };
      return { ...findings.find((finding) => finding.finding_key === key), poc: pocs[key], issue: text, files };
    };
    const report = await draftIssues(triagePath, tools.deps);
    expect(report.problems.map((problem) => [problem.finding_key, problem.problems])).toEqual([["issue-24", ['the service result has poc.language "rust" for a go finding']]]);
    const text = (key: string) => readFileSync(report.drafts.find((draft) => draft.finding_key === key)!.files[0], "utf-8");
    expect(text("issue-20")).toContain("cd sub/mod && go test -count=1 -timeout=0 -vet=off -v -run '^TestPoc_issue_20$' -race ./node/blockchain");
    expect(text("issue-20")).not.toMatch(/exit (code )?\d/);
    expect(text("issue-20")).toContain("With `fix.patch` also applied it fails.");
    expect(text("issue-1")).toContain("cd crates/node && cargo nextest run -p target_state --lib -E 'test(poc_issue_1)'");
    expect(text("issue-1")).toContain("(exit 0) and fails with the fix applied (exit 100).");
  });
});
