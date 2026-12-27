import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { CommandInput } from "../src/kernel/framework";
import { HttpTransport } from "../src/kernel/http";
import { ServiceClient, type PocJobRequest, type PocLanguage } from "../src/service/api";
import { customerGroup } from "../src/service/commands";
import { ServiceContext } from "../src/service/context";
import { gather, languageProblem, notReadyCode, planJobs, seedFindings, submitJobs, triageProblems, withLanguage, writeContext } from "../src/service/poc";
import { draftIssues, parsePoc, renderWriteUp, reproduceCommand } from "../src/service/poc-issues";
import { findingLanguage, isTestReference } from "../src/service/poc-sources";
import { readTriage, writeTriage } from "../src/service/poc-triage";
import { REVIEW_TOKEN, TARGET_TOKEN, githubAndService, issueBody, reviewCheckout, type ReviewCheckout } from "./fixtures/review-checkout";
import served from "./fixtures/poc-results-languages.json";
import languageCases from "./fixtures/poc-language-cases.json";
import languageResults from "./fixtures/poc-language-results.json";

const SERVICE = "https://service.invalid";
const configHome = mkdtempSync(join(tmpdir(), "secstant-poc-languages-config-"));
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

const LANGUAGE_ISSUES = [
  { number: 20, title: "Go in alpha", body: issueBody(["alpha/node/a.go"]) },
  { number: 21, title: "Go in beta", body: issueBody(["beta/node/b.go"]) },
  { number: 30, title: "TypeScript in alpha", body: issueBody(["alpha/src/view.ts", "alpha/package.json"]) },
  { number: 31, title: "Python in alpha", body: issueBody(["alpha/tool/check.py"]) },
  { number: 32, title: "Solidity in alpha", body: issueBody(["alpha/src/Vault.sol"]) },
  { number: 33, title: "TypeScript in beta", body: issueBody(["beta/src/view.ts"]) },
  { number: 34, title: "Rust and TypeScript in alpha", body: issueBody(["alpha/src/lib.rs", "alpha/src/view.ts"]) },
  { number: 35, title: "Go and Python in beta", body: issueBody(["beta/node/b.go", "beta/tool/check.py"]) },
  { number: 36, title: "TypeScript and Python in alpha", body: issueBody(["alpha/src/view.ts", "alpha/tool/check.py"]) },
  { number: 37, title: "An unknown file in alpha", body: issueBody(["alpha/README.md"]) },
  { number: 38, title: "Solidity in beta", body: issueBody(["beta/src/Vault.sol"]) },
  { number: 39, title: "Rust in workbook", body: issueBody(["workbook/src/lib.rs"]) },
];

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
    { extraIssues: () => LANGUAGE_ISSUES },
  );
  const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
  return { deps: { fetch: stub.fetch, service: async () => client }, client, posted, control };
}

type Harness = ReturnType<typeof harness>;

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

function refusedNewLanguage(body: PocJobRequest): Response | null {
  const index = body.findings.findIndex((finding) => finding.language !== "rust" && finding.language !== "go");
  if (index < 0) return null;
  return Response.json({ error: { code: "invalid_request", message: "unsupported language", details: { field: `findings[${index}].language` } } }, { status: 400 });
}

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

const reference = (file: string, in_target = true) => ({ file, symbol: null, line: null, snippet: null, in_target });

describe("the language of a finding", () => {
  test("each extension gives its language", () => {
    for (const [file, language] of [
      ["src/a.rs", "rust"],
      ["node/a.go", "go"],
      ["src/a.ts", "typescript"],
      ["src/a.tsx", "typescript"],
      ["src/a.mts", "typescript"],
      ["src/a.cts", "typescript"],
      ["tool/a.py", "python"],
      ["src/A.sol", "solidity"],
    ] as [string, PocLanguage][]) {
      expect(findingLanguage([reference(file)])).toBe(language);
    }
  });

  test("mixed references follow the precedence and unclear cases", () => {
    expect(findingLanguage([reference("src/lib.rs"), reference("src/a.ts")])).toBe("rust");
    expect(findingLanguage([reference("node/a.go"), reference("tool/a.py")])).toBe("go");
    expect(findingLanguage([reference("src/lib.rs"), reference("node/a.go"), reference("src/A.sol")])).toBe("both");
    expect(findingLanguage([reference("src/a.ts"), reference("src/b.tsx")])).toBe("typescript");
    expect(findingLanguage([reference("src/a.ts"), reference("tool/a.py")])).toBe("both");
    expect(findingLanguage([reference("tool/a.py"), reference("src/A.sol")])).toBe("both");
    expect(findingLanguage([reference("node/a.go", false), reference("tool/a.py")])).toBe("python");
    expect(findingLanguage([reference("src/a.ts.txt"), reference("ts"), reference("README.md")])).toBeNull();
    expect(findingLanguage([])).toBeNull();
  });

  test("a quoted snippet decides a new language before all in-target references", () => {
    const ref = (file: string, in_target = true, snippet: string | null = null) => ({ file, symbol: null, line: null, snippet, in_target });
    expect(findingLanguage([ref("contracts/Vault.sol", true, "contract Vault {}"), ref("test/vault.test.ts")])).toBe("solidity");
    expect(findingLanguage([ref("contracts/Vault.sol"), ref("test/vault.test.ts", true, "test(1)")])).toBe("solidity");
    expect(findingLanguage([ref("contracts/Vault.sol", true, "contract Vault {}"), ref("test/vault.test.ts", true, "test(1)")])).toBe("solidity");
    expect(findingLanguage([ref("contracts/Vault.sol"), ref("test/vault.test.ts")])).toBe("solidity");
    expect(findingLanguage([ref("contracts/Vault.sol")])).toBe("solidity");
    expect(findingLanguage([ref("src/lib.rs", true, "fn main() {}"), ref("contracts/Vault.sol", true, "contract Vault {}")])).toBe("rust");
    expect(findingLanguage([ref("src/lib.rs", true, "fn main() {}"), ref("node/a.go", true, "func main() {}"), ref("contracts/Vault.sol", true, "x")])).toBe("both");
    expect(findingLanguage([ref("src/lib.rs", false, "fn main() {}"), ref("contracts/Vault.sol", true, "contract Vault {}")])).toBe("solidity");
    expect(findingLanguage([ref("contracts/Vault.sol", true, "contract Vault {}"), ref("test/vault.test.ts", false, "test(1)")])).toBe("solidity");
  });

  test("a finding with several new languages or none is refused with poc_language_unclear and nothing is sent", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "unclear", ["issue-1", "issue-36", "issue-37"]);
    const { blocking } = triageProblems(await gather(triagePath, tools.deps, { includeCovered: false }), { minSeverity: "medium" });
    expect(blocking).toEqual([
      "issue-36: poc_language_unclear, its code references in the codebase name product code in Python and TypeScript (src/view.ts, tool/check.py). An issue can name files of one language in its Assets. Otherwise set selected false",
      "issue-37: poc_language_unclear, its code references in the codebase name no .rs, .go, .ts, .tsx, .mts, .cts, .py or .sol file (README.md). An issue can name files of one language in its Assets. Otherwise set selected false",
    ]);
    await expect(plan(tools, triagePath)).rejects.toMatchObject({ code: "poc_language_unclear", fields: { problems: blocking } });
    await expect(startCommand(tools, triagePath)).rejects.toMatchObject({ code: "poc_language_unclear" });
    expect(notReadyCode(["issue-1: not triaged", ...blocking])).toBe("poc_language_unclear");
    expect(tools.posted).toEqual([]);
    expect(readTriage(triagePath).jobs).toEqual([]);
  });
  test("test references are recognised by directory and file name", () => {
    for (const file of [
      "test/a.ts",
      "Tests/a.ts",
      "src/__tests__/a.ts",
      "packages/a/__tests__/x.ts",
      "src/a.test.ts",
      "src/a.spec.tsx",
      "tests/test_x.py",
      "pkg/x_test.py",
      "conftest.py",
      "test/Vault.t.sol",
      "script/D.s.sol",
    ]) {
      expect(isTestReference(file)).toBe(true);
    }
    for (const file of [
      "src/a.ts",
      "contracts/Vault.sol",
      "contracts/Attest.sol",
      "src/latest/Vault.sol",
      "scripts/deploy.ts",
      "app/latest.py",
      "src/contest.ts",
      "src/testing.ts",
    ]) {
      expect(isTestReference(file)).toBe(false);
    }
  });

  test("a checkout below a tests directory does not make a reference a test reference", async () => {
    const base = mkdtempSync(join(tmpdir(), "secstant-tests-checkout-"));
    try {
      const target = join(base, "tests", "repo");
      mkdirSync(dirname(target), { recursive: true });
      cpSync(fixture.root, target, { recursive: true });
      const checkoutPath = join(target, "review");
      const body = issueBody(null, ['```solidity title="contracts/Vault.sol::drain()"', "function drain() external {}", "```"]);
      const stub = githubAndService(
        SERVICE,
        (url) => {
          throw new Error(`Unexpected service request: ${url.href}`);
        },
        { extraIssues: () => [{ number: 40, title: "Drain", body }] },
      );
      const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
      const deps = { fetch: stub.fetch, service: async () => client };
      const { triage_path } = await writeContext(
        { checkout: checkoutPath, codebases: ["alpha"], withScanGuidance: false, dir: join(base, "batch"), confirm: { reviewRepo: true, codebases: true, threatModel: true } },
        deps,
      );
      const first = await gather(triage_path, deps, { includeCovered: false });
      seedFindings(first);
      const finding = first.triage.findings.find((entry) => entry.finding_key === "issue-40")!;
      finding.codebase = "alpha";
      finding.codebase_source = "user";
      writeTriage(triage_path, first.triage);
      const gathered = await gather(triage_path, deps, { includeCovered: false });
      const candidate = gathered.candidates.find((entry) => entry.finding_key === "issue-40")!;
      expect(gathered.checkout.top).toContain(join("tests", "repo"));
      expect(candidate.code_references).toHaveLength(1);
      expect(candidate.code_references[0].file).toBe("contracts/Vault.sol");
      expect(isTestReference(candidate.code_references[0].file)).toBe(false);
      expect(findingLanguage(candidate.code_references)).toBe("solidity");
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  test("the shared cases give their language or refusal, and product code decides the message", () => {
    const fixturePath = join(import.meta.dir, "fixtures/poc-language-cases.json");
    const raw = readFileSync(fixturePath, "utf-8");
    expect(createHash("sha256").update(raw).digest("hex")).toBe("a922870faadb3ef0aaf694611e9bee2d21e9cfcfd4148aed91f0632ce11261a1");
    expect(languageCases.cases).toHaveLength(14);
    const exactMessages: Record<string, string> = {
      "product code in two languages, both quoted":
        "issue-7: poc_language_unclear, its code references in the codebase name product code in Solidity and TypeScript (contracts/Vault.sol, scripts/deploy.ts). An issue can name files of one language in its Assets. Otherwise set selected false",
      "product code in two languages, none quoted":
        "issue-7: poc_language_unclear, its code references in the codebase name product code in Python and Solidity (contracts/Vault.sol, app/vault.py). An issue can name files of one language in its Assets. Otherwise set selected false",
      "test files of two languages and no product code":
        "issue-7: poc_language_unclear, its code references in the codebase name test files in Solidity and TypeScript (test/a.test.ts, test/B.t.sol). An issue can name files of one language in its Assets. Otherwise set selected false",
    };
    for (const entry of languageCases.cases) {
      const language = findingLanguage(entry.code_references);
      if ("language" in entry) {
        expect(language).toBe(entry.language);
        const request = {
          finding_key: "issue-7",
          source: { kind: "issue" as const, repository: "example/review", number: 7 },
          title: entry.name,
          body: "",
          code_references: entry.code_references,
          details: null,
          triage: {} as PocFindingRequest["triage"],
        };
        expect(withLanguage(request).language).toBe(entry.language);
      } else if (entry.refused === "rust and go" || entry.refused === "two languages") {
        expect(language).toBe("both");
      } else {
        expect(entry.refused).toBe("no language");
        expect(language).toBeNull();
      }
      if ("refused" in entry && entry.refused === "two languages") {
        const problem = languageProblem("issue-7", entry.code_references);
        expect(problem).not.toBeNull();
        expect(problem).toContain(entry.languages.join(" and "));
        expect(problem).toBe(exactMessages[entry.name]);
      }
    }
  });
});

describe("the request of a job", () => {
  test("each language is sent, stored and read again as patch-v2", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "languages", ["issue-1", "issue-20", "issue-30", "issue-31", "issue-32"]);
    await start(tools, triagePath);
    const expected = [
      ["issue-1", "rust"],
      ["issue-20", "go"],
      ["issue-30", "typescript"],
      ["issue-31", "python"],
      ["issue-32", "solidity"],
    ];
    expect(tools.posted.map((entry) => sent(entry.body))).toEqual([["alpha", "patch-v2", expected]]);
    expect(readTriage(triagePath).jobs[0].request.findings.map((finding) => [finding.finding_key, finding.language])).toEqual(expected);
  });

  test("rust or go references decide a finding beside files of new languages", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "precedence", ["issue-34", "issue-35"]);
    await start(tools, triagePath);
    expect(tools.posted.map((entry) => sent(entry.body))).toEqual([
      ["alpha", "patch-v2", [["issue-34", "rust"]]],
      ["beta", "patch-v2", [["issue-35", "go"]]],
    ]);
  });
});

describe("a service without the new languages", () => {
  test("the user is told, no job stays pending for the refused codebase, and the Rust codebase keeps its job", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-languages", ["issue-1", "issue-33"]);
    tools.control.answer = refusedNewLanguage;
    const error = await startCommand(tools, triagePath).then(() => null, (thrown: Error) => thrown);
    expect(error).toMatchObject({ code: "poc_language_unsupported", status: 400, fields: { started: [{ codebase: "alpha", poc_job_id: "poc_1" }] } });
    expect(error!.message).toContain("the service does not accept TypeScript findings yet, it refused the request of beta with the TypeScript findings issue-33. No job was started for beta and nothing was charged");
    expect(error!.message).toContain("Try again after the service is updated, or set selected false for the TypeScript findings");
    expect(error!.message).toContain("already started: alpha as poc_1");
    expect(readTriage(triagePath).jobs.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", "poc_1"]]);
  });

  test("a refused Solidity codebase does not stop the codebase after it", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-languages-middle", ["issue-1", "issue-38", "issue-39"]);
    tools.control.answer = refusedNewLanguage;
    const error = await startCommand(tools, triagePath).then(() => null, (thrown: Error) => thrown);
    expect(tools.posted.map((entry) => entry.body.target.label)).toEqual(["alpha", "beta", "workbook"]);
    expect(error).toMatchObject({
      code: "poc_language_unsupported",
      status: 400,
      fields: { started: [{ codebase: "alpha", poc_job_id: "poc_1" }, { codebase: "workbook", poc_job_id: "poc_3" }] },
    });
    expect(error!.message).toContain("beta");
    expect(error!.message).toContain("Solidity findings issue-38");
    expect(error!.message).toContain("No job was started for beta and nothing was charged");
    expect(error!.message).toContain("alpha as poc_1");
    expect(error!.message).toContain("workbook as poc_3");
    expect(readTriage(triagePath).jobs.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", "poc_1"], ["workbook", "poc_3"]]);
  });

  test("a refused request with only Rust and Go findings keeps the current message and stops the loop", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-languages-rust-go", ["issue-1", "issue-21"]);
    tools.control.answer = (body) => {
      const index = body.findings.findIndex((finding) => finding.language === "go");
      if (index < 0) return null;
      return Response.json({ error: { code: "invalid_request", message: "unsupported language", details: { field: `findings[${index}].language` } } }, { status: 400 });
    };
    const error = await startCommand(tools, triagePath).then(() => null, (thrown: Error) => thrown);
    expect(error).toMatchObject({ code: "poc_language_unsupported", status: 400, fields: { started: [{ codebase: "alpha", poc_job_id: "poc_1" }] } });
    expect(error!.message).toBe(
      "the service does not accept Go findings yet, it refused the request of beta with the Go findings issue-21. No job was started for beta and nothing was charged. Try again after the service is updated, or set selected false for the Go findings. already started: alpha as poc_1, run poc start again to retry the rest",
    );
    expect(tools.posted.map((entry) => entry.body.target.label)).toEqual(["alpha", "beta"]);
    expect(readTriage(triagePath).jobs.map((job) => [job.codebase, job.poc_job_id])).toEqual([["alpha", "poc_1"]]);
  });

  test("a mixed job is refused whole and never sent as rust-patch-v1", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-languages-mixed", ["issue-1", "issue-30"]);
    tools.control.answer = refusedNewLanguage;
    const error = await start(tools, triagePath).then(() => null, (thrown: Error) => thrown);
    expect(error).toMatchObject({ code: "poc_language_unsupported" });
    expect(error!.message).toContain("the TypeScript findings issue-30");
    expect(error!.message).not.toContain("issue-1");
    expect(tools.posted.map((entry) => entry.body.format)).toEqual(["patch-v2"]);
    expect(readTriage(triagePath).jobs).toEqual([]);
  });

  test("a pending new-language request stays pending under its key when refused, as an earlier send may have started a job", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "old-languages-resend", ["issue-33"]);
    tools.control.answer = lost;
    await expect(start(tools, triagePath)).rejects.toThrow("stays pending");
    tools.control.answer = refusedNewLanguage;
    const refusal = await start(tools, triagePath).then(() => null, (thrown: Error) => thrown);
    expect(refusal).toMatchObject({ code: "poc_language_unsupported" });
    expect(refusal!.message).toContain("An earlier send may have started a job, so the request stays pending");
    expect(refusal!.message).toContain("check secstant poc list --repository example/beta for its job, then run secstant poc start --abandon beta");
    expect(refusal!.message).not.toContain("nothing was charged");
    tools.control.answer = null;
    await start(tools, triagePath);
    expect(tools.posted[2]).toEqual(tools.posted[0]);
    expect(readTriage(triagePath).jobs[0].poc_job_id).toBe("poc_3");
  });

  test("another refused field keeps the service's own message", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "other-field", ["issue-30"]);
    tools.control.answer = () => Response.json({ error: { code: "invalid_request", message: "bad title", details: { field: "findings[0].title" } } }, { status: 400 });
    await expect(startCommand(tools, triagePath)).rejects.toThrow("bad title");
    expect(readTriage(triagePath).jobs).toEqual([]);
  });
});

describe("a new language PoC result", () => {
  const typescript = served["issue-30"];
  const python = served["issue-31"];
  const solidity = served["issue-32"];
  const results = [
    [typescript, "issue-30", "typescript"],
    [python, "issue-31", "python"],
    [solidity, "issue-32", "solidity"],
  ] as const;

  test("the results are accepted and give their commands", () => {
    const parsed = results.map(([poc, key, language]) => parsePoc(poc, key, language));
    expect(parsed).toEqual([typescript, python, solidity] as unknown as typeof parsed);
    expect(parsed.map((poc) => (typeof poc === "string" ? poc : reproduceCommand(poc)))).toEqual([
      "npx vitest run src/poc_issue_30.test.ts",
      "python3 -m pytest tests/test_poc_issue_31.py::test_poc_issue_31",
      "forge test -vvv --match-path test/PocIssue32.t.sol --match-contract '^PocIssue32$' --match-test '^test_poc_issue_32\\(\\)$'",
    ]);
  });

  test("a missing field, a field of another language and a wrong language are refused by name", () => {
    for (const [poc, key, language] of results) {
      for (const field of Object.keys(poc)) {
        const { [field]: _removed, ...rest } = poc as Record<string, unknown>;
        expect(parsePoc(rest, key, language)).toBe(`the service result has no poc.${field}`);
        if (field !== "language") expect(parsePoc({ ...poc, [field]: null }, key, language)).toBe(`the service result has no poc.${field}`);
      }
    }
    expect(parsePoc({ ...typescript, go_flags: "" }, "issue-30", "typescript")).toBe("the service result has poc.go_flags, which is not a field of a typescript finding");
    expect(parsePoc({ ...typescript, test_contract: "PocIssue30" }, "issue-30", "typescript")).toBe("the service result has poc.test_contract, which is not a field of a typescript finding");
    expect(parsePoc({ ...python, runner: "vitest" }, "issue-31", "python")).toBe("the service result has poc.runner, which is not a field of a python finding");
    expect(parsePoc({ ...solidity, runner_config: "" }, "issue-32", "solidity")).toBe("the service result has poc.runner_config, which is not a field of a solidity finding");
    expect(parsePoc(typescript, "issue-30", "python")).toBe('the service result has poc.language "typescript" for a python finding');
  });

  test("each language refuses values outside its rules by field name", () => {
    for (const [poc, key, language] of results) {
      for (const field of ["project_dir", "test_file"] as const) {
        for (const value of ["/abs", "..", "a/../../b", "a\nb"]) {
          expect(parsePoc({ ...poc, [field]: value }, key, language)).toStartWith(`the service result is refused, poc.${field} `);
        }
      }
    }

    for (const testFile of ["src/a.ts", "src/a.tsx", "src/a.mts", "src/a.cts"]) {
      expect(parsePoc({ ...typescript, test_file: testFile }, "issue-30", "typescript")).toEqual({ ...typescript, test_file: testFile });
    }
    for (const testFile of ["src/a.js", "src/a.py"]) {
      expect(parsePoc({ ...typescript, test_file: testFile }, "issue-30", "typescript")).toBe("the service result is refused, poc.test_file does not end in .ts, .tsx, .mts or .cts");
    }
    for (const runner of ["mocha", "Vitest", "node"]) {
      expect(parsePoc({ ...typescript, runner }, "issue-30", "typescript")).toBe("the service result is refused, poc.runner is not vitest or jest");
    }
    expect(parsePoc({ ...typescript, runner: "jest" }, "issue-30", "typescript")).toEqual({ ...typescript, runner: "jest" });
    for (const runnerConfig of ["", "vitest.config.ts", "config/vitest.mts"]) {
      expect(parsePoc({ ...typescript, runner_config: runnerConfig }, "issue-30", "typescript")).toEqual({ ...typescript, runner_config: runnerConfig });
    }
    for (const runnerConfig of ["/abs", "..", "a/../../b", "a\nb"]) {
      expect(parsePoc({ ...typescript, runner_config: runnerConfig }, "issue-30", "typescript")).toStartWith("the service result is refused, poc.runner_config ");
    }
    expect(parsePoc({ ...typescript, test_filter: "poc_issue_31" }, "issue-30", "typescript")).toBe("the service result is refused, poc.test_filter is not poc_issue_30");

    for (const testFile of ["tests/a.js", "tests/a.ts"]) {
      expect(parsePoc({ ...python, test_file: testFile }, "issue-31", "python")).toBe("the service result is refused, poc.test_file does not end in .py");
    }
    expect(parsePoc({ ...python, test_filter: "test_poc_issue_30" }, "issue-31", "python")).toBe("the service result is refused, poc.test_filter is not test_poc_issue_31");

    for (const testFile of ["test/a.ts", "test/a.sol.txt"]) {
      expect(parsePoc({ ...solidity, test_file: testFile }, "issue-32", "solidity")).toBe("the service result is refused, poc.test_file does not end in .sol");
    }
    for (const testContract of ["1Bad", "Bad-Name", "Bad.Name", "A B"]) {
      expect(parsePoc({ ...solidity, test_contract: testContract }, "issue-32", "solidity")).toBe("the service result is refused, poc.test_contract is not a contract name of letters, digits and underscores");
    }
    expect(parsePoc({ ...solidity, test_contract: "_Poc_1" }, "issue-32", "solidity")).toEqual({ ...solidity, test_contract: "_Poc_1" });
    for (const testFilter of ["test_poc_32", "^test_poc_32\\(\\)$|^test$", "^test_poc_32()$"]) {
      expect(parsePoc({ ...solidity, test_filter: testFilter }, "issue-32", "solidity")).toBe("the service result is refused, poc.test_filter is not ^test_poc_issue_32\\(\\)$");
    }
  });
  test("path fields follow the scanner rule", () => {
    const invalid = ["-x", "--help", "a/--x.ts", "a/-b/c.py", "a b/c.sol", "a/.../b.ts", "a/./b.test.ts", "a/.", "./a", "a//b.ts", "a/"];
    for (const [poc, key, language] of results) {
      for (const value of invalid) {
        expect(parsePoc({ ...poc, project_dir: value }, key, language)).toStartWith("the service result is refused, poc.project_dir ");
        expect(parsePoc({ ...poc, test_file: value }, key, language)).toStartWith("the service result is refused, poc.test_file ");
      }
      expect(parsePoc({ ...poc, test_file: "." }, key, language)).toStartWith("the service result is refused, poc.test_file ");
      for (const value of [".", "packages/core", "packages/@scope/name", "@scope/pkg/x.ts", "a/@scope/x.ts", "@x", "packages/core@2/x.ts", "a.b/c_d/e-f.ts"]) {
        expect(parsePoc({ ...poc, project_dir: value }, key, language)).toEqual({ ...poc, project_dir: value });
      }
    }
    for (const value of ["-x", "--help", "a/--x.ts", "a/-b/config.ts", "a b/config.ts", "a/.../config.ts", "a/./config.ts", "a/.", "."]) {
      expect(parsePoc({ ...typescript, runner_config: value }, "issue-30", "typescript")).toStartWith("the service result is refused, poc.runner_config ");
    }
    for (const value of ["src/a-b.test.ts", "packages/@scope/name.ts", "@scope/pkg/x.ts", "a/@scope/x.ts", "packages/core@2/x.ts", "a.b/c_d/e-f.ts"]) {
      expect(parsePoc({ ...typescript, test_file: value }, "issue-30", "typescript")).toEqual({ ...typescript, test_file: value });
    }
    for (const value of ["test/a-b.py", "packages/@scope/name.py", "@scope/pkg/x.py", "a/@scope/x.py", "packages/core@2/x.py", "a.b/c_d/e-f.py"]) {
      expect(parsePoc({ ...python, test_file: value }, "issue-31", "python")).toEqual({ ...python, test_file: value });
    }
    for (const value of ["test/a-b.sol", "packages/@scope/name.sol", "@scope/pkg/x.sol", "a/@scope/x.sol", "packages/core@2/x.sol", "a.b/c_d/e-f.sol"]) {
      expect(parsePoc({ ...solidity, test_file: value }, "issue-32", "solidity")).toEqual({ ...solidity, test_file: value });
    }
    for (const value of ["vitest.config.ts", "config/vitest.config.ts", "packages/@scope/name", "@scope/pkg/x.ts", "a/@scope/x.ts", "@x", "packages/core@2/x.ts", "a.b/c_d/e-f.ts"]) {
      expect(parsePoc({ ...typescript, runner_config: value }, "issue-30", "typescript")).toEqual({ ...typescript, runner_config: value });
    }
  });
});

describe("an environment note", () => {
  const note = "npm installed without the frozen lock in root ., because package-lock.json is out of date with package.json. Not pinned by the lock: is-number@7.0.0";
  const results = [
    [served["issue-30"], "issue-30", "typescript"],
    [served["issue-31"], "issue-31", "python"],
    [served["issue-32"], "issue-32", "solidity"],
  ] as const;

  test("TypeScript, Python and Solidity clean control characters, treat an empty note as absent and refuse an invalid or long note", () => {
    const dirty = "npm installed\u001b[31m without\u0007 the frozen lock";
    const cleaned = "npm installed[31m without the frozen lock";
    for (const [poc, key, language] of results) {
      expect(parsePoc({ ...poc, environment_note: note }, key, language)).toEqual({ ...poc, environment_note: note });
      expect(parsePoc({ ...poc, environment_note: "x".repeat(4000) }, key, language)).toEqual({ ...poc, environment_note: "x".repeat(4000) });
      expect(parsePoc({ ...poc, environment_note: dirty }, key, language)).toEqual({ ...poc, environment_note: cleaned });
      expect(parsePoc({ ...poc, environment_note: "a\nb\tc\u0000\u001b\u007f\u0085\u009f" }, key, language)).toEqual({ ...poc, environment_note: "abc" });
      expect(parsePoc({ ...poc, environment_note: "x".repeat(4000) + "\u0007" }, key, language)).toEqual({ ...poc, environment_note: "x".repeat(4000) });
      expect(parsePoc({ ...poc, environment_note: "\u0000\u0007\u001b\u007f\u0085\u009f" }, key, language)).toEqual(poc);
      expect(parsePoc({ ...poc, environment_note: "" }, key, language)).toEqual(poc);
      for (const value of [null, 42, "x".repeat(4001)]) {
        const problem = parsePoc({ ...poc, environment_note: value }, key, language);
        expect(typeof problem).toBe("string");
        expect(problem).toContain("environment_note");
      }
    }
  });

  test("the write-up uses the cleaned environment note in inline code", () => {
    const dirty = "npm installed\u001b[31m without\u0007 the frozen lock";
    const cleaned = "npm installed[31m without the frozen lock";
    const parsed = parsePoc({ ...served["issue-30"], environment_note: dirty }, "issue-30", "typescript");
    if (typeof parsed === "string") throw new Error(parsed);
    const text = renderWriteUp({
      marker: `<!-- secstant-poc issue-30 ${"a".repeat(64)} -->`,
      repository: "example/alpha",
      commit: "0".repeat(40),
      summary: null,
      rating: { impact: "high", likelihood: "medium", severity: "high" },
      labelRating: null,
      trigger: "A peer sends a frame.",
      impact: null,
      requirements: ["Default configuration"],
      rootCause: null,
      poc: parsed,
      pocDescription: "The test sends the frame.",
      fixDescription: "Check the length.",
      testPatch: "test.patch\n",
      fixPatch: "fix.patch\n",
    }).full;
    expect(text).toContain(`Environment note: \`${cleaned}\`\n`);
    expect(text).not.toContain("\u001b");
    expect(text).not.toContain("\u0007");
  });

  test("the write-up shows the note directly after the reproduce command and leaves output unchanged without it", () => {
    const parts = (poc: unknown) => ({
      marker: `<!-- secstant-poc issue-30 ${"a".repeat(64)} -->`,
      repository: "example/alpha",
      commit: "0".repeat(40),
      summary: null,
      rating: { impact: "high", likelihood: "medium", severity: "high" },
      labelRating: null,
      trigger: "A peer sends a frame.",
      impact: null,
      requirements: ["Default configuration"],
      rootCause: null,
      poc,
      pocDescription: "The test sends the frame.",
      fixDescription: "Check the length.",
      testPatch: "test.patch\n",
      fixPatch: "fix.patch\n",
    }) as unknown as Parameters<typeof renderWriteUp>[0];
    for (const [poc, key, language] of results) {
      const parsed = parsePoc(poc, key, language);
      if (typeof parsed === "string") throw new Error(parsed);
      const without = renderWriteUp(parts(parsed)).full;
      expect(without).not.toContain("Environment note:");
      const withNote = renderWriteUp(parts({ ...parsed, environment_note: note })).full;
      const block = ["```", reproduceCommand(parsed), "```"].join("\n");
      expect(withNote).toContain(`${block}\nEnvironment note: \`${note}\`\n\nThe test passes on the pinned commit.`);
      expect(withNote.replace(`Environment note: \`${note}\`\n`, "")).toBe(without);
    }
  });

  test("the write-up puts package names in inline code and fences backticks with a longer run", () => {
    const parts = (environmentNote: string) => ({
      marker: `<!-- secstant-poc issue-30 ${"a".repeat(64)} -->`,
      repository: "example/alpha",
      commit: "0".repeat(40),
      summary: null,
      rating: { impact: "high", likelihood: "medium", severity: "high" },
      labelRating: null,
      trigger: "A peer sends a frame.",
      impact: null,
      requirements: ["Default configuration"],
      rootCause: null,
      poc: { ...served["issue-30"], environment_note: environmentNote },
      pocDescription: "The test sends the frame.",
      fixDescription: "Check the length.",
      testPatch: "test.patch\n",
      fixPatch: "fix.patch\n",
    }) as unknown as Parameters<typeof renderWriteUp>[0];
    const scoped = "npm installed without the frozen lock in root ., because package-lock.json is out of date with package.json. Not pinned by the lock: @types/node@22.0.0";
    expect(renderWriteUp(parts(scoped)).full).toContain(`Environment note: \`${scoped}\`\n`);
    const withTick = "npm installed; package `vault` is unpinned";
    expect(renderWriteUp(parts(withTick)).full).toContain(`Environment note: \`\`${withTick}\`\`\n`);
    const atEnds = "`vault` is unpinned";
    expect(renderWriteUp(parts(atEnds)).full).toContain("Environment note: `` `vault` is unpinned``\n");
  });

  test("the draft shows the note directly after the reproduce command, and without it the draft is byte for byte as before", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "env-note-draft", ["issue-30"]);
    await start(tools, triagePath);
    const files = ["test.patch", "fix.patch"].map((name) => ({ name, text: `${name}\n`, sha256: createHash("sha256").update(`${name}\n`).digest("hex"), bytes: name.length + 1 }));
    const findings = [
      {
        finding_key: "issue-30",
        source: { kind: "issue", repository: "example/review", number: 30 },
        title: "t",
        status: "confirmed",
        severity: "high",
        verdict_reason: null,
        error: null,
        files: files.map((file) => file.name),
      },
    ];
    let current: Record<string, unknown> = {};
    tools.control.read = (path) => {
      const key = /\/findings\/([^/]+)$/.exec(path)?.[1];
      if (!key) return { id: "poc_1", status: "completed", format: "patch-v2", target: { repository: "example/alpha", commit_sha: fixture.commits.alpha }, counts: {}, findings };
      const issue = { title: null, summary: null, trigger: "A peer sends a frame.", impact: null, root_cause: null, poc_description: "The test sends the frame.", fix_description: "Check the length." };
      return { ...findings.find((finding) => finding.finding_key === key), poc: { ...served["issue-30"], ...current }, issue, files };
    };
    const withoutReport = await draftIssues(triagePath, tools.deps);
    expect(withoutReport.problems).toEqual([]);
    const draftFile = withoutReport.drafts.find((draft) => draft.finding_key === "issue-30")!.files[0];
    const withoutText = readFileSync(draftFile, "utf-8");
    expect(withoutText).not.toContain("Environment note:");
    current = { environment_note: note };
    const withReport = await draftIssues(triagePath, tools.deps);
    expect(withReport.problems).toEqual([]);
    const withText = readFileSync(withReport.drafts.find((draft) => draft.finding_key === "issue-30")!.files[0], "utf-8");
    expect(withText).toContain(`Environment note: \`${note}\`\n\nThe test passes on the pinned commit.`);
    expect(withText.replace(`Environment note: \`${note}\`\n`, "")).toBe(withoutText);
  });
});

describe("the printed command for a new language", () => {
  const parsed = (value: unknown, key: string, language: PocLanguage) => {
    const poc = parsePoc(value, key, language);
    if (typeof poc === "string") throw new Error(poc);
    return poc;
  };

  test("TypeScript uses each runner with and without project_dir and runner_config", () => {
    const base = served["issue-30"];
    const print = (extra: Record<string, unknown>) => reproduceCommand(parsed({ ...base, ...extra }, "issue-30", "typescript"));
    expect(print({})).toBe("npx vitest run src/poc_issue_30.test.ts");
    expect(print({ runner: "jest" })).toBe("npx jest --runTestsByPath src/poc_issue_30.test.ts");
    expect(print({ project_dir: "app" })).toBe("cd app && npx vitest run src/poc_issue_30.test.ts");
    expect(print({ runner: "jest", project_dir: "app" })).toBe("cd app && npx jest --runTestsByPath src/poc_issue_30.test.ts");
    expect(print({ runner_config: "vitest.config.ts" })).toBe("npx vitest --config vitest.config.ts run src/poc_issue_30.test.ts");
    expect(print({ runner: "jest", runner_config: "jest.config.js" })).toBe("npx jest --config jest.config.js --runTestsByPath src/poc_issue_30.test.ts");
    expect(print({ project_dir: "app", runner_config: "vitest.config.ts" })).toBe("cd app && npx vitest --config vitest.config.ts run src/poc_issue_30.test.ts");
    expect(print({ project_dir: "app", runner: "jest", runner_config: "jest.config.js" })).toBe("cd app && npx jest --config jest.config.js --runTestsByPath src/poc_issue_30.test.ts");
  });

  test("Python and Solidity commands use each project directory", () => {
    const python = served["issue-31"];
    const solidity = served["issue-32"];
    expect(reproduceCommand(parsed(python, "issue-31", "python"))).toBe("python3 -m pytest tests/test_poc_issue_31.py::test_poc_issue_31");
    expect(reproduceCommand(parsed({ ...python, project_dir: "app" }, "issue-31", "python"))).toBe("cd app && python3 -m pytest tests/test_poc_issue_31.py::test_poc_issue_31");
    const scoped = parsed({ ...python, test_file: "@scope/tests/test_poc_issue_7.py", test_filter: "test_poc_issue_7" }, "issue-7", "python");
    expect(reproduceCommand(scoped)).toBe("python3 -m pytest ./@scope/tests/test_poc_issue_7.py::test_poc_issue_7");
    expect(reproduceCommand(parsed(solidity, "issue-32", "solidity"))).toBe("forge test -vvv --match-path test/PocIssue32.t.sol --match-contract '^PocIssue32$' --match-test '^test_poc_issue_32\\(\\)$'");
    expect(reproduceCommand(parsed({ ...solidity, project_dir: "app" }, "issue-32", "solidity"))).toBe("cd app && forge test -vvv --match-path test/PocIssue32.t.sol --match-contract '^PocIssue32$' --match-test '^test_poc_issue_32\\(\\)$'");
  });

  test("every value is shell quoted", () => {
    const typescript = parsed({ ...served["issue-30"], project_dir: "a~b", runner: "jest", runner_config: "config/a~b.ts", test_file: "src/a~b.test.ts" }, "issue-30", "typescript");
    expect(reproduceCommand(typescript)).toBe("cd 'a~b' && npx jest --config 'config/a~b.ts' --runTestsByPath 'src/a~b.test.ts'");
    const python = parsed({ ...served["issue-31"], project_dir: "a~b", test_file: "tests/a~b.py" }, "issue-31", "python");
    expect(reproduceCommand(python)).toBe("cd 'a~b' && python3 -m pytest 'tests/a~b.py::test_poc_issue_31'");
    const solidity = parsed({ ...served["issue-32"], project_dir: "a~b", test_file: "test/a~b.t.sol" }, "issue-32", "solidity");
    expect(reproduceCommand(solidity)).toBe("cd 'a~b' && forge test -vvv --match-path 'test/a~b.t.sol' --match-contract '^PocIssue32$' --match-test '^test_poc_issue_32\\(\\)$'");
  });
});

describe("the write-up of a new language", () => {
  test("a TypeScript finding uses the Go wording and its command", async () => {
    const tools = harness();
    const triagePath = await triaged(tools, "writeup", ["issue-30"]);
    await start(tools, triagePath);
    const files = ["test.patch", "fix.patch"].map((name) => ({ name, text: `${name}\n`, sha256: createHash("sha256").update(`${name}\n`).digest("hex"), bytes: name.length + 1 }));
    const findings = [
      {
        finding_key: "issue-30",
        source: { kind: "issue", repository: "example/review", number: 30 },
        title: "t",
        status: "confirmed",
        severity: "high",
        verdict_reason: null,
        error: null,
        files: files.map((file) => file.name),
      },
    ];
    tools.control.read = (path) => {
      const key = /\/findings\/([^/]+)$/.exec(path)?.[1];
      if (!key) return { id: "poc_1", status: "completed", format: "patch-v2", target: { repository: "example/alpha", commit_sha: fixture.commits.alpha }, counts: {}, findings };
      const issue = { title: null, summary: null, trigger: "A peer sends a frame.", impact: null, root_cause: null, poc_description: "The test sends the frame.", fix_description: "Check the length." };
      return { ...findings.find((finding) => finding.finding_key === key), poc: served["issue-30"], issue, files };
    };
    const report = await draftIssues(triagePath, tools.deps);
    expect(report.problems).toEqual([]);
    const text = readFileSync(report.drafts.find((draft) => draft.finding_key === "issue-30")!.files[0], "utf-8");
    expect(text).toContain("npx vitest run src/poc_issue_30.test.ts");
    expect(text).not.toMatch(/exit (code )?\d/);
    expect(text).toContain("The test passes on that commit and fails with the fix applied.");
    expect(text).toContain("The test passes on the pinned commit. With `fix.patch` also applied it fails.");
  });

  test("TypeScript, Python and Solidity pocs omit the Rust exit codes", () => {
    for (const [key, language] of [
      ["issue-30", "typescript"],
      ["issue-31", "python"],
      ["issue-32", "solidity"],
    ] as const) {
      const poc = parsePoc(served[key], key, language);
      if (typeof poc === "string") throw new Error(poc);
      const text = renderWriteUp({
        marker: `<!-- secstant-poc ${key} ${"a".repeat(64)} -->`,
        repository: "example/alpha",
        commit: "0".repeat(40),
        summary: null,
        rating: { impact: "high", likelihood: "medium", severity: "high" },
        labelRating: null,
        trigger: "A peer sends a frame.",
        impact: null,
        requirements: ["Default configuration"],
        rootCause: null,
        poc,
        pocDescription: "The test sends the frame.",
        fixDescription: "Check the length.",
        testPatch: "test.patch\n",
        fixPatch: "fix.patch\n",
      }).full;
      expect(text).toContain(reproduceCommand(poc));
      for (const exit of ["(exit 0)", "(exit 100)", "with exit code 100"]) expect(text).not.toContain(exit);
    }
  });
});

describe("the shared result fixture", () => {
  const fixturePath = join(import.meta.dir, "fixtures/poc-language-results.json");

  test("the fixture matches the contract hash and each result is accepted only for its own language", () => {
    const raw = readFileSync(fixturePath, "utf-8");
    expect(createHash("sha256").update(raw).digest("hex")).toBe("f3cb1bc4848cef7db4abb3c493bac82f4517068d37dd02c5423348c35ec25005");
    expect(languageResults.finding_key).toBe("issue-7");
    const expected = {
      typescript: "cd packages/core && npx vitest --config vitest.config.ts run src/poc_issue_7.test.ts",
      python: "python3 -m pytest tests/test_poc_issue_7.py::test_poc_issue_7",
      solidity: "forge test -vvv --match-path test/PocIssue7.t.sol --match-contract '^PocIssue7$' --match-test '^test_poc_issue_7\\(\\)$'",
    } as const;
    for (const language of ["typescript", "python", "solidity"] as const) {
      const result = languageResults.results[language];
      const poc = parsePoc(result, "issue-7", language);
      expect(typeof poc).not.toBe("string");
      expect(poc).toEqual(result);
      if (typeof poc === "string") throw new Error(poc);
      expect(reproduceCommand(poc)).toBe(expected[language]);
      for (const other of ["rust", "go", "typescript", "python", "solidity"] as const) {
        if (other === language) continue;
        expect(parsePoc(result, "issue-7", other)).toBe(`the service result has poc.language ${JSON.stringify(language)} for a ${other} finding`);
      }
    }
  });

  test("the shared environment note example parses, prints its command and stands in inline code in the draft write-up", () => {
    const example = languageResults.environment_note_example;
    const parsed = parsePoc(example, "issue-7", "typescript");
    expect(typeof parsed).not.toBe("string");
    expect(parsed).toEqual(example);
    if (typeof parsed === "string") throw new Error(parsed);
    expect(reproduceCommand(parsed)).toStartWith("cd packages/@scope/core && ");
    const text = renderWriteUp({
      marker: `<!-- secstant-poc issue-7 ${"a".repeat(64)} -->`,
      repository: "example/alpha",
      commit: "0".repeat(40),
      summary: null,
      rating: { impact: "high", likelihood: "medium", severity: "high" },
      labelRating: null,
      trigger: "A peer sends a frame.",
      impact: null,
      requirements: ["Default configuration"],
      rootCause: null,
      poc: parsed,
      pocDescription: "The test sends the frame.",
      fixDescription: "Check the length.",
      testPatch: "test.patch\n",
      fixPatch: "fix.patch\n",
    }).full;
    expect(text).toContain(`Environment note: \`${example.environment_note}\`\n`);
  });
});

describe("an environment failure", () => {
  test("poc show displays a failed job's whole error and the same error of a Rust finding", async () => {
    const message = "poc-patch failed: compiled_image_missing: compiled target image unavailable for build tier 'partial'; dynamic/proof stages require a fresh full or scoped build";
    const error = { code: "poc_failed", message };
    const job = {
      id: "poc_failed",
      status: "failed",
      format: "patch-v2",
      target: { label: "alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: "a".repeat(40) },
      model: null,
      created_date: "2026-12-18T02:10:00Z",
      completed_date: "2026-12-18T02:11:00Z",
      estimated_completion_seconds: null,
      instances: 1,
      created_by: { user_id: "usr_1" },
      counts: { error: 1 },
      cost_usd: null,
      error,
      findings: [{ finding_key: "issue-1", source: { kind: "issue", repository: "example/review", number: 1 }, title: "Frame length overflows", status: "error", severity: "high", verdict_reason: null, error, files: [] }],
    };
    const stub = githubAndService(SERVICE, (url) => {
      if (url.pathname === "/portal/v1/poc/jobs/poc_failed") return Response.json(job);
      throw new Error(`Unexpected service request: ${url.href}`);
    });
    const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(stub.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(client);
    try {
      const input = new CommandInput(["poc_failed"], {});
      const context = new ServiceContext(input);
      const printed: string[] = [];
      spyOn(context, "print").mockImplementation((text: string) => void printed.push(text));
      const code = await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc show")!.run(context, input);
      expect(code).toBe(1);
      expect(printed.join("\n")).toContain("compiled target image unavailable for build tier 'partial'; dynamic/proof stages require a fresh full or scoped build");
    } finally {
      service.mockRestore();
      network.mockRestore();
    }
  });

  test("poc show displays the code and the reason line", async () => {
    const line = "No matching distribution found for examplepkg==9.9.9";
    const job = {
      id: "poc_env",
      status: "failed",
      format: "patch-v2",
      target: { label: "alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: "a".repeat(40) },
      model: null,
      created_date: "2026-12-18T02:10:00Z",
      completed_date: "2026-12-18T02:11:00Z",
      estimated_completion_seconds: null,
      instances: 1,
      created_by: { user_id: "usr_1" },
      counts: { error: 1 },
      cost_usd: null,
      error: { code: "poc_environment_failed", message: `the job environment build failed at step install.\n${line}` },
      findings: [],
    };
    const stub = githubAndService(SERVICE, (url) => {
      if (url.pathname === "/portal/v1/poc/jobs/poc_env") return Response.json(job);
      throw new Error(`Unexpected service request: ${url.href}`);
    });
    const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(stub.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(client);
    try {
      const input = new CommandInput(["poc_env"], {});
      const context = new ServiceContext(input);
      const printed: string[] = [];
      spyOn(context, "print").mockImplementation((text: string) => void printed.push(text));
      const code = await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc show")!.run(context, input);
      expect(code).toBe(1);
      expect(printed.join("\n")).toContain("poc_environment_failed");
      expect(printed.join("\n")).toContain(line);
    } finally {
      service.mockRestore();
      network.mockRestore();
    }
  });
});

describe("poc show finding reasons", () => {
  const baseJob = (id: string, findings: unknown[], overrides: Record<string, unknown> = {}) => ({
    id,
    status: "completed",
    format: "patch-v2",
    target: { label: "alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: "a".repeat(40) },
    model: null,
    created_date: "2026-12-18T02:10:00Z",
    completed_date: "2026-12-18T02:11:00Z",
    estimated_completion_seconds: null,
    instances: 1,
    created_by: { user_id: "usr_1" },
    counts: {},
    cost_usd: null,
    error: null,
    findings,
    ...overrides,
  });
  const finding = (key: string, number: number, title: string, status: string, reason: string | null, error: { code: string; message: string } | null = null) => ({
    finding_key: key,
    source: { kind: "issue", repository: "example/review", number },
    title,
    status,
    severity: "high",
    verdict_reason: reason,
    error,
    files: [],
  });

  async function showJob(job: ReturnType<typeof baseJob>): Promise<string> {
    const stub = githubAndService(SERVICE, (url) => {
      if (url.pathname === `/portal/v1/poc/jobs/${job.id}`) return Response.json(job);
      throw new Error(`Unexpected service request: ${url.href}`);
    });
    const client = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(stub.fetch, { preconnect: fetch.preconnect }));
    const service = spyOn(ServiceContext.prototype, "service").mockResolvedValue(client);
    try {
      const input = new CommandInput([job.id], {});
      const context = new ServiceContext(input);
      const printed: string[] = [];
      spyOn(context, "print").mockImplementation((text: string) => void printed.push(text));
      const code = await customerGroup.commands.find((entry) => entry.path.join(" ") === "poc show")!.run(context, input);
      expect(code).toBe(job.status === "failed" ? 1 : 0);
      return printed.join("\n");
    } finally {
      service.mockRestore();
      network.mockRestore();
    }
  }

  test("a completed job prints the whole reason of a cut finding below the table", async () => {
    const message = "poc-patch failed: compiled_image_missing: compiled target image unavailable for build tier 'partial'; dynamic/proof stages require a fresh full or scoped build";
    const job = baseJob("poc_reason", [
      finding("issue-30", 30, "View trusts a frame", "confirmed", "shown on pinned code, gone with the fix"),
      finding("issue-1", 1, "Frame length overflows", "error", null, { code: "poc_failed", message }),
    ], { counts: { confirmed: 1, error: 1 } });
    const text = await showJob(job);
    const line = text.split("\n").find((entry) => entry.startsWith("issue-1: "));
    expect(line).toBe(`issue-1: poc_failed: ${message}`);
    expect(line).toContain("compiled target image unavailable for build tier 'partial'; dynamic/proof stages require a fresh full or scoped build");
    expect(text).toContain(`\n\nissue-1: poc_failed: ${message}`);
  });

  test("a job whose reasons are 60 characters or shorter prints the same text as before", async () => {
    const job = baseJob("poc_short", [
      finding("issue-30", 30, "View trusts a frame", "confirmed", "shown on pinned code, gone with the fix"),
      finding("issue-1", 1, "Frame length overflows", "error", null, { code: "poc_failed", message: "short message" }),
    ], { counts: { confirmed: 1, error: 1 } });
    const expected = [
      "poc job   poc_short",
      "status    completed",
      "target    example/alpha @ aaaaaaaaaaaa",
      "created   2026-12-18 02:10 by usr_1",
      "model     -",
      "findings  2: 1 confirmed, 1 error",
      "cost      -",
      "error     -",
      "",
      "FINDING   STATUS     SEVERITY  TITLE                   REASON",
      "issue-30  confirmed  high      View trusts a frame     shown on pinned code, gone with the fix",
      "issue-1   error      high      Frame length overflows  poc_failed: short message",
    ].join("\n");
    expect(await showJob(job)).toBe(expected);
  });

  test("a Go finding with a long verdict reason and no error prints the whole reason", async () => {
    const verdict = "the test failed because the target left a child process running after the timeout and the runner reported process_left";
    const job = baseJob("poc_go_reason", [
      finding("issue-20", 20, "Go test left a process", "confirmed", verdict),
    ], { counts: { confirmed: 1 } });
    const text = await showJob(job);
    const line = text.split("\n").find((entry) => entry.startsWith("issue-20: "));
    expect(line).toBe(`issue-20: ${verdict}`);
    expect(text).toContain(`\n\nissue-20: ${verdict}`);
  });
});
