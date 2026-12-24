import { afterAll, afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResultSchema, ElicitRequestSchema, ToolListChangedNotificationSchema, type ElicitResult } from "@modelcontextprotocol/sdk/types.js";
import { CommandInput } from "../src/kernel/framework";
import { HttpTransport } from "../src/kernel/http";
import { ServiceClient, type PocJobRequest } from "../src/service/api";
import { ServiceAuth } from "../src/service/auth";
import { registerServiceTools, ServiceSession } from "../src/service/mcp";
import { POC_MCP_INSTRUCTIONS } from "../src/service/poc-mcp";
import { gather, planJobs } from "../src/service/poc";
import { readTriage, triageOf, writeTriage, type TriageFinding } from "../src/service/poc-triage";
import { REVIEW_TOKEN, TARGET_TOKEN, githubAndService, issueBody, reviewCheckout, type ReviewCheckout } from "./fixtures/review-checkout";

const SERVICE = "https://service.invalid";
const configHome = mkdtempSync(join(tmpdir(), "secstant-poc-mcp-config-"));
const previous = {
  config: process.env.XDG_CONFIG_HOME,
  store: process.env.SECSTANT_CREDENTIALS_STORE,
  review: process.env.SECSTANT_REVIEW_GITHUB_TOKEN,
  target: process.env.SECSTANT_GITHUB_TOKEN,
};
let fixture: ReviewCheckout;

beforeAll(() => {
  process.env.XDG_CONFIG_HOME = configHome;
  process.env.SECSTANT_CREDENTIALS_STORE = "file";
  process.env.SECSTANT_REVIEW_GITHUB_TOKEN = REVIEW_TOKEN;
  process.env.SECSTANT_GITHUB_TOKEN = TARGET_TOKEN;
  fixture = reviewCheckout();
});

afterAll(() => {
  for (const [name, value] of [
    ["XDG_CONFIG_HOME", previous.config],
    ["SECSTANT_CREDENTIALS_STORE", previous.store],
    ["SECSTANT_REVIEW_GITHUB_TOKEN", previous.review],
    ["SECSTANT_GITHUB_TOKEN", previous.target],
  ] as const) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  rmSync(configHome, { recursive: true, force: true });
  rmSync(fixture.root, { recursive: true, force: true });
});

function storeSignIn(staff: boolean, userId = "user_1", poc?: boolean): void {
  mkdirSync(join(configHome, "secstant"), { recursive: true });
  const entry = { clientId: "client_1", apiUrl: "https://api.workos.example", organizationId: null, user: { id: userId }, tokens: "file", accessToken: "a", refreshToken: "r", staff, ...(poc === undefined ? {} : { poc }) };
  writeFileSync(join(configHome, "secstant", "credentials.json"), JSON.stringify({ version: 2, service: SERVICE, servers: { [SERVICE]: entry } }));
}

const SCAN = {
  scan_id: "scan_1",
  status: "completed",
  organisation: { id: "org_1", name: "Example" },
  repository: { name: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: "0".repeat(40) },
  guidance: null as string | null,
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
      affected_functions: ["parse"],
      vuln_classes: ["integer-overflow"],
      entry_path: null,
      entry_trust: null,
      enabling_flags: null,
      fork_gate: null,
    },
  ],
};

const TEST_PATCH = "diff --git a/src/lib.rs b/src/lib.rs\n";

function counts(findings: { status: string }[]) {
  const of = (status: string) => findings.filter((finding) => finding.status === status).length;
  return { confirmed: of("confirmed"), not_reproduced: of("not_reproduced"), inconclusive: 0, dismissed: 0, failed_review: 0, error: 0, cancelled: of("cancelled"), pending: 0, running: of("running") };
}

function pocJob(
  id: string,
  status: string,
  findings: { finding_key: string; status: string }[],
  error: { code: string; message: string } | null = null,
  findingError: { code: string; message: string } | null = null,
) {
  return {
    id,
    status,
    format: "rust-patch-v1",
    target: { label: "alpha", repository: "example/alpha", clone_url: "https://github.com/example/alpha", commit_sha: "1".repeat(40) },
    model: null,
    created_date: "2026-12-18T02:10:00Z",
    completed_date: null,
    estimated_completion_seconds: status === "running" ? 5400 : null,
    instances: 1,
    created_by: { user_id: "usr_1" },
    counts: counts(findings),
    cost_usd: null,
    error,
    findings: findings.map((finding) => ({
      ...finding,
      source: { kind: "issue", repository: "example/review", number: 1 },
      title: "Frame length overflows",
      severity: "high",
      verdict_reason: finding.status === "confirmed" ? "shown on pinned code, gone with the fix" : finding.status === "not_reproduced" ? "the test passed with no fix" : null,
      error: findingError,
      files: finding.status === "confirmed" ? ["test.patch"] : [],
    })),
  };
}

interface World {
  posted: { body: PocJobRequest; key: string | null }[];
  jobReads: string[];
  jobStatus: Map<string, string[]>;
  scan: typeof SCAN;
  extraIssues: { number: number; title: string; body: string }[];
  jobError: { code: string; message: string } | null;
  findingError: { code: string; message: string } | null;
  findingPoc?: Record<string, unknown>;
}

function harness() {
  const world: World = { posted: [], jobReads: [], jobStatus: new Map(), scan: structuredClone(SCAN), extraIssues: [], jobError: null, findingError: null };
  let next = 1;
  const stub = githubAndService(SERVICE, (url, init) => {
    if (url.pathname === "/portal/v1/poc/jobs" && init?.method === "POST") {
      const body = JSON.parse(String(init.body)) as PocJobRequest;
      world.posted.push({ body, key: new Headers(init.headers).get("Idempotency-Key") });
      return Response.json({ id: `poc_${next++}`, status: "pending", finding_count: body.findings.length, instances: 2, replayed: false }, { status: 202 });
    }
    if (url.pathname === "/portal/v1/poc/scans/scan_1/findings") return Response.json(world.scan);
    const job = /^\/portal\/v1\/poc\/jobs\/(poc_[0-9]+)$/.exec(url.pathname);
    if (job) {
      world.jobReads.push(job[1]);
      const statuses = world.jobStatus.get(job[1]) ?? ["completed"];
      const status = statuses.length > 1 ? statuses.shift()! : statuses[0];
      const findings =
        status === "completed"
          ? [{ finding_key: "issue-1", status: "confirmed" }, { finding_key: "issue-9", status: "not_reproduced" }]
          : status === "cancelled"
            ? [{ finding_key: "issue-9", status: "cancelled" }]
            : [{ finding_key: "issue-1", status: "running" }];
      return Response.json(pocJob(job[1], status, findings, world.jobError, world.findingError));
    }
    const finding = /^\/portal\/v1\/poc\/jobs\/(poc_[0-9]+)\/findings\/issue-1$/.exec(url.pathname);
    if (finding) {
      return Response.json({
        finding_key: "issue-1",
        status: "confirmed",
        ...(world.findingPoc === undefined ? {} : { poc: world.findingPoc }),
        files: [{ name: "test.patch", text: TEST_PATCH, sha256: createHash("sha256").update(TEST_PATCH).digest("hex"), bytes: Buffer.byteLength(TEST_PATCH) }],
      });
    }
    if (url.pathname === "/portal/v1/company/scans") return Response.json({ scans: [], limit: 20, offset: 0 });
    throw new Error(`Unexpected service request: ${url.href}`);
  }, { extraIssues: () => world.extraIssues });
  const service = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation: stub.fetch, retryBudgetMs: 0 }));
  return { world, stub, service };
}

type Answer = ElicitResult["action"] | "fails";

interface Connected {
  client: Client;
  server: McpServer;
  session: ServiceSession;
  world: World;
  captured: ReturnType<typeof harness>["stub"]["captured"];
  results: string[];
  questions: string[];
  answers: (Answer | Promise<Answer>)[];
  listChanges: number;
  call(name: string, args: Record<string, unknown>): Promise<{ isError: boolean; body: Record<string, any> }>;
  tools(): Promise<string[]>;
}

const open: Connected[] = [];
const restores: (() => void)[] = [];

afterEach(async () => {
  for (const connection of open.splice(0)) await Promise.all([connection.client.close(), connection.server.close()]);
  for (const restore of restores.splice(0)) restore();
});

async function connect(options: { staff: boolean | null; poc?: boolean; dialogs?: boolean; service?: ServiceClient }): Promise<Connected> {
  if (options.staff === null) rmSync(join(configHome, "secstant"), { recursive: true, force: true });
  else storeSignIn(options.staff, "user_1", options.poc);
  const { world, stub, service: stubbed } = harness();
  const service = options.service ?? stubbed;
  const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(stub.fetch, { preconnect: fetch.preconnect }));
  restores.push(() => network.mockRestore());
  const session = new ServiceSession(new CommandInput([], { service: SERVICE }));
  session.pocPollMs = 5;
  const context = session.context();
  context.service = async () => service;
  session.context = () => context;
  const peer = { name: "poc-mcp-test", version: "1" };
  const server = new McpServer(peer);
  registerServiceTools(server, session);
  const client = new Client(peer, options.dialogs ? { capabilities: { elicitation: {} } } : undefined);
  const connected: Connected = {
    client,
    server,
    session,
    world,
    captured: stub.captured,
    results: [],
    questions: [],
    answers: [],
    listChanges: 0,
    async call(name, args) {
      const reply = CallToolResultSchema.parse(await client.callTool({ name, arguments: args }));
      const [item] = reply.content;
      if (item.type !== "text") throw new Error("Expected text result");
      connected.results.push(item.text);
      if (reply.isError === true && !item.text.startsWith("{")) return { isError: true, body: { text: item.text } };
      return { isError: reply.isError === true, body: JSON.parse(item.text) };
    },
    async tools() {
      return (await client.listTools()).tools.map((tool) => tool.name);
    },
  };
  if (options.dialogs) {
    client.setRequestHandler(ElicitRequestSchema, async ({ params }) => {
      connected.questions.push(params.message);
      const action = await (connected.answers.shift() ?? "accept");
      if (action === "fails") throw new Error("no dialog");
      return { action };
    });
  }
  client.setNotificationHandler(ToolListChangedNotificationSchema, () => {
    connected.listChanges += 1;
  });
  const [local, remote] = InMemoryTransport.createLinkedPair();
  await server.connect(remote);
  await client.connect(local);
  open.push(connected);
  return connected;
}

function rate(finding: Partial<TriageFinding> & { finding_key: string }, overrides: Record<string, unknown> = {}) {
  return {
    finding_key: finding.finding_key,
    validity: "valid",
    impact: "high",
    likelihood: "medium",
    severity: "high",
    rating_source: "labels",
    entry_point: "P2P peers",
    trust_boundary: "untrusted",
    trust_boundary_source: "threat_model",
    rationale: "Reachable from any peer.",
    impact_rationale: "Crashes the node.",
    likelihood_rationale: "Needs one message.",
    requirements: ["Default configuration"],
    label_rating: { impact: "high", likelihood: "medium", severity: "high" },
    ...overrides,
  };
}

let batch = 0;

async function confirmedBatch(mcp: Connected, extra: Record<string, unknown> = {}): Promise<string> {
  const dir = join(fixture.root, `mcp-batch-${++batch}`);
  const testing = join(fixture.root, `testing-${batch}.md`);
  writeFileSync(testing, "# Testing configuration\n## alpha\nDefault profile.\n");
  const result = await mcp.call("secstant_poc_context", {
    checkout: fixture.top,
    dir,
    testing_configuration: testing,
    user_confirmed_repositories: true,
    user_confirmed_threat_model: true,
    ...extra,
  });
  expect(result.isError).toBe(false);
  return result.body.triage_path as string;
}

async function triagedBatch(mcp: Connected, selected: string[]): Promise<string> {
  const triagePath = await confirmedBatch(mcp);
  await mcp.call("secstant_poc_findings", { triage_path: triagePath });
  const triage = readTriage(triagePath);
  const entries = triage.findings
    .filter((finding) => finding.existing_poc.length === 0)
    .map((finding) => ({ ...rate(finding), selected: selected.includes(finding.finding_key), open_questions: [] as string[] }));
  const recorded = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: entries });
  expect(recorded.isError).toBe(false);
  return triagePath;
}

describe("poc tool registration", () => {
  const WORKOS = "https://api.workos.invalid";

  function signingIn() {
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const organizationOf = new Map<string, string>();
    const tokenFor = (organizationId: string) => {
      const access = `${encode({ alg: "RS256" })}.${encode({ sub: "user_1", sid: `session_${organizationOf.size + 1}`, exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
      organizationOf.set(access, organizationId);
      return access;
    };
    const state: { staff: boolean; poc?: boolean; meReads: number; accounts: { id: string; name: string; workosOrganisationId: string }[] | null; fault: boolean } = {
      staff: true,
      meReads: 0,
      accounts: null,
      fault: false,
    };
    const fetchStub = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input instanceof Request ? input.url : input));
      if (url.origin === WORKOS) {
        if (url.pathname === "/user_management/authorize/device") {
          return Response.json({ device_code: "device", user_code: "ABCD-EFGH", verification_uri: "https://auth.example.com/device", verification_uri_complete: "https://auth.example.com/device?user_code=ABCD-EFGH", expires_in: 300, interval: 0.01 });
        }
        const organizationId = new URLSearchParams(String(init?.body ?? "")).get("organization_id") ?? "org_1";
        return Response.json({ access_token: tokenFor(organizationId), refresh_token: `refresh-${organizationId}`, organization_id: organizationId, user: { id: "user_1", email: "person@example.com", first_name: "P", last_name: "R" } });
      }
      if (url.origin !== SERVICE) throw new Error(`Unexpected request: ${url.href}`);
      const organizationId = organizationOf.get(new Headers(init?.headers).get("Authorization")?.replace(/^Bearer /, "") ?? "");
      if (!organizationId) return Response.json({ error: { code: "missing_authorization", message: "no" } }, { status: 401 });
      if (url.pathname === "/portal/v1/accounts") {
        return state.accounts ? Response.json({ accounts: state.accounts }) : Response.json({ error: { code: "not_found", message: "Not found" } }, { status: 404 });
      }
      const unavailable = () => Response.json({ error: { code: "portal_unavailable", message: "down" } }, { status: 503 });
      if (url.pathname === "/portal/v1/company") return state.fault ? unavailable() : Response.json({ user: {}, company: { id: "account-a", name: "Acme" } });
      if (url.pathname === "/portal/v1/company/units") return Response.json({ units: [] });
      if (url.pathname === "/portal/v1/me") {
        state.meReads += 1;
        if (state.fault) return unavailable();
        return Response.json({ workosUserId: "user_1", staff: state.staff, ...(state.poc === undefined ? {} : { poc: state.poc }) });
      }
      if (url.pathname === "/portal/v1/company/scans") return Response.json({ scans: [], limit: 20, offset: 0 });
      throw new Error(`Unexpected service request: ${url.href}`);
    }) as typeof fetch;
    const auth = new ServiceAuth(SERVICE, { waitMs: 5000, openBrowser: false, announce: () => {} }, () => ({ clientId: "client_1", apiUrl: WORKOS }), { fetch: fetchStub, open: () => true });
    const service = new ServiceClient(new HttpTransport({ baseUrl: SERVICE, auth, fetchImplementation: fetchStub, retryBudgetMs: 0 }));
    return { state, service, auth, fetch: fetchStub };
  }

  test("with no sign-in no PoC tool or text is listed, and a staff sign-in during a call adds the tools through the service's staff answer", async () => {
    const signIn = signingIn();
    const mcp = await connect({ staff: null, service: signIn.service });
    const listed = await mcp.client.listTools();
    expect(listed.tools.map((tool) => tool.name).filter((name) => name.startsWith("secstant_poc_"))).toEqual([]);
    expect(JSON.stringify(listed).toLowerCase()).not.toContain("poc");
    const refused = await mcp.call("secstant_poc_context", { checkout: fixture.top });
    expect(refused).toMatchObject({ isError: true, body: { text: expect.stringContaining("disabled") } });

    const before = mcp.listChanges;
    expect((await mcp.call("secstant_scan_list", {})).isError).toBe(false);
    expect(signIn.state.meReads).toBe(1);
    await Bun.sleep(10);
    expect(mcp.listChanges).toBeGreaterThan(before);
    const tools = await mcp.tools();
    for (const name of ["secstant_poc_context", "secstant_poc_findings", "secstant_poc_triage", "secstant_poc_start", "secstant_poc_get"]) expect(tools).toContain(name);
    const wait = (await mcp.client.listTools()).tools.find((tool) => tool.name === "secstant_wait")!;
    expect(wait.description).toContain("poc:<id>");
  });

  test("a non-staff sign-in during a call adds no tool, and a staff answer that turns false removes them", async () => {
    const customer = signingIn();
    customer.state.staff = false;
    const plain = await connect({ staff: null, service: customer.service });
    await plain.call("secstant_scan_list", {});
    expect(customer.state.meReads).toBe(1);
    expect((await plain.tools()).filter((name) => name.startsWith("secstant_poc_"))).toEqual([]);

    const staff = signingIn();
    const mcp = await connect({ staff: null, service: staff.service });
    await mcp.call("secstant_scan_list", {});
    expect(await mcp.tools()).toContain("secstant_poc_start");
    staff.state.staff = false;
    const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(staff.fetch, { preconnect: fetch.preconnect }));
    try {
      const context = mcp.session.context();
      spyOn(context, "storedSignInOnly").mockReturnValue({ auth: staff.auth, client: staff.service });
      mcp.session.context = () => context;
      await mcp.session.refreshPocAccess();
    } finally {
      network.mockRestore();
    }
    expect(staff.state.meReads).toBe(2);
    expect((await mcp.tools()).filter((name) => name.startsWith("secstant_poc_"))).toEqual([]);
  });

  test("a /me answer with poc true adds the tools for a non-staff sign-in, and poc false keeps them away from staff", async () => {
    const member = signingIn();
    member.state.staff = false;
    member.state.poc = true;
    const mcp = await connect({ staff: null, service: member.service });
    await mcp.call("secstant_scan_list", {});
    expect(member.state.meReads).toBe(1);
    const listed = await mcp.client.listTools();
    expect(listed.tools.map((tool) => tool.name)).toContain("secstant_poc_start");
    expect(JSON.stringify(listed).toLowerCase()).not.toContain("staff");

    const off = signingIn();
    off.state.poc = false;
    const staff = await connect({ staff: null, service: off.service });
    await staff.call("secstant_scan_list", {});
    expect(off.state.meReads).toBe(1);
    expect((await staff.tools()).filter((name) => name.startsWith("secstant_poc_"))).toEqual([]);
  });

  test("a stored sign-in decides the tools before any /me read, with poc first and staff when poc is absent", async () => {
    for (const [staff, poc, shown] of [[true, undefined, true], [false, true, true], [true, false, false], [false, undefined, false]] as const) {
      const mcp = await connect({ staff, poc });
      expect((await mcp.tools()).includes("secstant_poc_start")).toBe(shown);
    }
  });

  function freshContexts(mcp: Connected, signIn: ReturnType<typeof signingIn>): void {
    mcp.session.context = () => {
      const context = ServiceSession.prototype.context.call(mcp.session);
      context.service = async () => signIn.service;
      spyOn(context, "serviceAuth").mockReturnValue(signIn.auth);
      return context;
    };
  }

  async function switchDuringFault(poc: boolean | undefined, staff = false) {
    const signIn = signingIn();
    signIn.state.staff = staff;
    signIn.state.poc = poc;
    const mcp = await connect({ staff: null, service: signIn.service });
    freshContexts(mcp, signIn);
    expect((await mcp.call("secstant_scan_list", {})).isError).toBe(false);
    signIn.state.accounts = [
      { id: "account-a", name: "Acme", workosOrganisationId: "org_1" },
      { id: "account-b", name: "Beta", workosOrganisationId: "org_2" },
    ];
    const listedBefore = await mcp.tools();
    signIn.state.fault = true;
    const failed = await mcp.call("secstant_account", { account: "Beta" });
    signIn.state.fault = false;
    const listedDuring = await mcp.tools();
    const reads = signIn.state.meReads;
    const retried = await mcp.call("secstant_account", { account: "Beta" });
    return { listedBefore, failed, listedDuring, retried, retryReads: signIn.state.meReads - reads, listedAfter: await mcp.tools() };
  }

  test("a member's account switch during a Portal fault reports the warning with the error, and a retry reads /me and restores the tools", async () => {
    const member = await switchDuringFault(true);
    expect(member.listedBefore).toContain("secstant_poc_start");
    expect(member.failed.isError).toBe(true);
    expect(member.failed.body.code).toBe("portal_unavailable");
    expect(member.failed.body.warnings).toEqual([expect.stringContaining("could not check the PoC access of this sign-in")]);
    expect(member.failed.body.warnings[0]).toContain("the PoC tools stay hidden until the account switch is repeated, secstant login runs or the MCP server restarts");
    expect(member.listedDuring.filter((name) => name.startsWith("secstant_poc_"))).toEqual([]);
    expect(member.retried.isError).toBe(false);
    expect(member.retryReads).toBe(1);
    expect(member.listedAfter).toContain("secstant_poc_start");
  });

  test("a staff account switch during a Portal fault keeps the tools and gives no warning", async () => {
    const staff = await switchDuringFault(undefined, true);
    expect(staff.listedBefore).toContain("secstant_poc_start");
    expect(staff.failed.isError).toBe(true);
    expect(staff.failed.body.warnings).toBeUndefined();
    expect(staff.listedDuring).toContain("secstant_poc_start");
  });

  test("a customer's account switch during a Portal fault shows no PoC text", async () => {
    const customer = await switchDuringFault(false);
    expect(customer.failed.isError).toBe(true);
    expect(customer.failed.body.warnings).toBeUndefined();
    expect(JSON.stringify(customer.failed.body).toLowerCase()).not.toContain("poc");
    expect(customer.retried.isError).toBe(false);
    expect(JSON.stringify(customer.retried.body).toLowerCase()).not.toContain("poc");
    expect(customer.listedAfter.filter((name) => name.startsWith("secstant_poc_"))).toEqual([]);
  });

  async function stdio(staffCached: boolean, staffNow: boolean, pocCached?: boolean, pocNow?: boolean, meFails = false) {
    let meReads = 0;
    const home = mkdtempSync(join(tmpdir(), "secstant-poc-stdio-"));
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const token = `${encode({ alg: "RS256" })}.${encode({ sub: "user_1", sid: "session_1", exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
    const service = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(request) {
        if (new URL(request.url).pathname === "/portal/v1/me") {
          meReads += 1;
          if (meFails) return Response.json({ error: { code: "portal_unavailable", message: "down" } }, { status: 503 });
          return Response.json({ workosUserId: "user_1", staff: staffNow, ...(pocNow === undefined ? {} : { poc: pocNow }) });
        }
        return new Response(null, { status: 404 });
      },
    });
    const url = service.url.origin;
    mkdirSync(join(home, "secstant"));
    const entry = { clientId: "client_1", apiUrl: "https://api.workos.invalid", organizationId: null, user: { id: "user_1" }, tokens: "file", accessToken: token, refreshToken: "r", staff: staffCached, ...(pocCached === undefined ? {} : { poc: pocCached }) };
    writeFileSync(join(home, "secstant", "credentials.json"), JSON.stringify({ version: 2, service: url, servers: { [url]: entry } }));
    const client = new Client({ name: "poc-stdio-test", version: "1" });
    let changed = 0;
    client.setNotificationHandler(ToolListChangedNotificationSchema, () => {
      changed += 1;
    });
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: ["--no-env-file", "src/index.ts", "mcp"],
      cwd: join(import.meta.dir, ".."),
      env: { PATH: process.env.PATH ?? "", XDG_CONFIG_HOME: home, SECSTANT_CREDENTIALS_STORE: "file", SECSTANT_SERVICE: url, SECSTANT_GH_LOGIN: "off" },
      stderr: "pipe",
    });
    let stderr = "";
    transport.stderr?.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    await client.connect(transport);
    for (let waited = 0; !meFails && (pocCached ?? staffCached) !== (pocNow ?? staffNow) && changed === 0 && waited < 5000; waited += 50) await Bun.sleep(50);
    if (meFails) {
      for (let waited = 0; meReads === 0 && waited < 5000; waited += 50) await Bun.sleep(50);
      for (let waited = 0; !stderr.includes("secstant mcp:") && waited < 1000; waited += 50) await Bun.sleep(50);
    }
    const instructions = client.getInstructions() ?? "";
    const tools = (await client.listTools()).tools;
    await client.close();
    await service.stop(true);
    rmSync(home, { recursive: true, force: true });
    return { instructions, tools, changed, stderr, meReads };
  }

  test("a failed /me read at secstant mcp start shows a customer no PoC text", async () => {
    const customer = await stdio(false, false, undefined, undefined, true);
    expect(customer.meReads).toBeGreaterThan(0);
    expect(customer.stderr.toLowerCase()).not.toContain("poc");
    expect(JSON.stringify(customer.tools).toLowerCase()).not.toContain("poc");
  });

  test("a failed /me read at secstant mcp start warns a member whose cached PoC access was open", async () => {
    const member = await stdio(false, false, true, undefined, true);
    expect(member.meReads).toBeGreaterThan(0);
    expect(member.stderr).toContain("secstant mcp: could not check the PoC access of the stored sign-in");
    expect(member.tools.map((tool) => tool.name)).toContain("secstant_poc_start");
  });

  test("secstant mcp puts the PoC paragraph in a staff tool's description, never in the instructions", async () => {
    const staff = await stdio(true, true);
    expect(staff.instructions.toLowerCase()).not.toContain("poc");
    expect(staff.tools.find((tool) => tool.name === "secstant_poc_context")!.description).toContain(POC_MCP_INSTRUCTIONS);
    const customer = await stdio(false, false);
    expect(customer.instructions.toLowerCase()).not.toContain("poc");
    expect(JSON.stringify(customer.tools).toLowerCase()).not.toContain("poc");
  });

  test("secstant mcp reads poc at start, keeps the tools for a member and removes them when poc turned false", async () => {
    const member = await stdio(false, false, undefined, true);
    expect(member.changed).toBeGreaterThan(0);
    expect(member.tools.map((tool) => tool.name)).toContain("secstant_poc_start");
    const removed = await stdio(false, false, true, false);
    expect(removed.changed).toBeGreaterThan(0);
    expect(removed.tools.map((tool) => tool.name).filter((name) => name.startsWith("secstant_poc_"))).toEqual([]);
  });

  test("secstant mcp reads the staff flag at start and adds the tools when it turned true", async () => {
    const refreshed = await stdio(false, true);
    expect(refreshed.changed).toBeGreaterThan(0);
    expect(refreshed.tools.map((tool) => tool.name)).toContain("secstant_poc_start");
    expect(refreshed.instructions.toLowerCase()).not.toContain("poc");
    expect(refreshed.tools.find((tool) => tool.name === "secstant_poc_context")!.description).toContain(POC_MCP_INSTRUCTIONS);
  });
});

describe("1.5 prompts, step 1", () => {
  test("row 1a without dialogs: context shows the review repository and codebases, records no confirmation, and names the terminal start", async () => {
    const mcp = await connect({ staff: true });
    const dir = join(fixture.root, "row-1a");
    const first = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir });
    expect(first.body.confirmed).toEqual({ review_repo: false, codebases: false, threat_model: false });
    expect(first.body.next).toContain("Show the user the review repository example/review, its branch");
    expect(first.body.next).toContain(`alpha (example/alpha @ ${fixture.commits.alpha.slice(0, 12)})`);
    expect(first.body.next).toContain("The other submodules are exporter, workbook");
    expect(first.body.next).toContain(`secstant poc start --triage ${first.body.triage_path} asks them before it starts any job`);
    const second = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, user_confirmed_repositories: true, user_confirmed_threat_model: true });
    expect(second.body.confirmed).toEqual({ review_repo: false, codebases: false, threat_model: false });
    const triage = readTriage(second.body.triage_path);
    expect(triage.review_repo.confirmed_by_user).toBe(false);
    expect(triage.codebases.some((codebase) => codebase.confirmed_by_user)).toBe(false);
    expect(triage.threat_model.confirmed_by_user).toBe(false);
  });

  test("row 1a with dialogs: only an accepted dialog confirms, whatever the arguments say", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const dir = join(fixture.root, "row-1a-dialog");
    const first = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir });
    expect(first.body.next).toContain("That call shows the user a dialog for each confirmation");
    mcp.answers.push("decline", "accept");
    const declined = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, user_confirmed_repositories: true, user_confirmed_threat_model: true });
    expect(mcp.questions[0]).toContain("Use the review repository example/review");
    expect(mcp.questions[1]).toContain("Use these files as the threat model");
    expect(declined.body.confirmed).toEqual({ review_repo: false, codebases: false, threat_model: true });
    expect(declined.body.next).toContain("The user did not confirm. The review repository and codebases are not confirmed");
    expect(readTriage(declined.body.triage_path).review_repo.confirmed_by_user).toBe(false);
  });

  test("row 1b: a checked-out commit that differs is named, the recorded commit is used, and the user can pick the checked-out one", async () => {
    const mcp = await connect({ staff: true });
    const dir = join(fixture.root, "row-1b");
    const first = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir });
    const beta = first.body.codebases.find((codebase: { key: string }) => codebase.key === "beta");
    expect(first.body.next).toContain(`The checked-out commit of beta is ${beta.worktree_commit_sha.slice(0, 12)}, which differs from the commit ${fixture.commits.beta.slice(0, 12)} recorded at HEAD`);
    expect(readTriage(first.body.triage_path).codebases.find((codebase) => codebase.key === "beta")!.commit_sha).toBe(fixture.commits.beta);
    const picked = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, codebase_commits: { beta: "checked_out" } });
    expect(readTriage(picked.body.triage_path).codebases.find((codebase) => codebase.key === "beta")!.commit_sha).toBe(beta.worktree_commit_sha);
  });

  test("row 1c: the input question offers open issues, a completed scan and a new scan", async () => {
    const mcp = await connect({ staff: true });
    const first = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir: join(fixture.root, "row-1c") });
    expect(first.body.next).toContain("The open issues of the review repository are the default");
    expect(first.body.next).toContain("scan_id");
    expect(first.body.next).toContain("new_scan");
  });

  test("row 1c new scan: next names secstant_estimate_create and offers the codebase's repository and commit", async () => {
    const mcp = await connect({ staff: true });
    const handoff = await mcp.call("secstant_poc_context", { checkout: fixture.top, new_scan: ["alpha"] });
    expect(handoff.body).toMatchObject({ status: "new_scan", scans: [{ codebase: "alpha", repository: "example/alpha", ref: fixture.commits.alpha }] });
    expect(handoff.body.next).toContain("secstant_estimate_create");
    expect(handoff.body.next).toContain(`example/alpha at commit ${fixture.commits.alpha}`);
    expect(handoff.body.next).toContain("secstant_scan_start");
    expect(handoff.body.next).toContain("credit hold");
    expect(handoff.body.next).toContain("secstant_poc_context with checkout and scan_id");
    expect(mcp.world.posted).toHaveLength(0);
  });

  test("row 1d: a scan at another commit asks which commit the PoCs run on, and an absent scan commit fails loudly", async () => {
    const mcp = await connect({ staff: true });
    const dir = join(fixture.root, "row-1d");
    const first = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, scan_id: "scan_1" });
    expect(first.body.scan.commit_differs).toBe(true);
    expect(first.body.next).toContain(`Scan scan_1 ran on example/alpha at ${"0".repeat(12)}, and the codebase alpha is pinned at ${fixture.commits.alpha.slice(0, 12)}`);
    expect(first.body.next).toContain('codebase_commits {"alpha": "scan"}');
    expect(first.body.next).not.toContain("Ask the user which input to use");
    const absent = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, scan_id: "scan_1", codebase_commits: { alpha: "scan" } });
    expect(absent).toMatchObject({ isError: true, body: { code: "commit_unavailable" } });
  });
});

describe("1.5 prompts, steps 2 and 3", () => {
  test("row 2: a missing testing configuration is drafted, confirmed and passed as a path", async () => {
    const mcp = await connect({ staff: true });
    const dir = join(fixture.root, "row-2");
    const first = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir });
    expect(first.body.missing_documents).toEqual(["testing-configuration.md"]);
    expect(first.body.next).toContain("docs/testing-configuration.md is missing from the review repository. Draft it from each codebase at its pinned commit");
    expect(first.body.next).toContain("commit the file to the review repository");
    const path = join(fixture.root, "row-2-testing.md");
    writeFileSync(path, "# Testing configuration\n");
    const second = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, testing_configuration: path });
    expect(second.body.missing_documents).toEqual([]);
    expect(readFileSync(join(dir, "threat-model", "testing-configuration.md"), "utf-8")).toBe("# Testing configuration\n");
  });

  test("row 3a: with issues as input the threat-model question is asked for every batch", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await confirmedBatch(mcp);
    expect(readTriage(triagePath).threat_model.confirmed_by_user).toBe(true);
    const fresh = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir: join(fixture.root, "row-3a") });
    expect(fresh.body.next).toContain("Ask the user whether trust-boundaries.md (docs/trust-boundaries.md), impact.md (docs/impact.md) are the threat model. Ask it for every batch");
  });

  test("row 3b: a scan with empty guidance gets the same question", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const result = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir: join(fixture.root, "row-3b"), scan_id: "scan_1" });
    expect(result.body.scan.guidance_present).toBe(false);
    expect(result.body.next).toContain("Ask the user whether trust-boundaries.md (docs/trust-boundaries.md), impact.md (docs/impact.md) are the threat model");
  });

  test("row 3c: a scan with guidance asks for the repo files alone or with scan-guidance.md", async () => {
    const mcp = await connect({ staff: true });
    mcp.world.scan.guidance = "Peers are untrusted. The admin API is trusted.";
    const dir = join(fixture.root, "row-3c");
    const first = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, scan_id: "scan_1" });
    expect(first.body.next).toContain("Scan scan_1 has guidance. Ask the user whether the threat model is trust-boundaries.md (docs/trust-boundaries.md), impact.md (docs/impact.md) alone, or with the scan's guidance added as scan-guidance.md");
    const added = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, scan_id: "scan_1", with_scan_guidance: true });
    expect(added.body.documents.map((document: { name: string }) => document.name)).toContain("scan-guidance.md");
    expect(readTriage(added.body.triage_path).threat_model.includes_scan_guidance).toBe(true);
  });
});

describe("1.5 prompts, steps 4 and 5", () => {
  test("rows 4 and 5a: findings ask for triage, and an unspecified trust boundary is the user's answer", async () => {
    const mcp = await connect({ staff: true });
    const triagePath = await confirmedBatch(mcp);
    const listed = await mcp.call("secstant_poc_findings", { triage_path: triagePath, keys: ["issue-1"] });
    expect(listed.body.added_to_triage).toBe(9);
    expect(listed.body.excluded).toBe(2);
    expect(listed.body.full[0].body).toContain("## Assets");
    expect(listed.body.next).toContain("candidates still need triage");
    expect(listed.body.next).toContain("When the threat model does not name the entry point, or does not say whether that boundary is trusted, ask the user and record their words in user_answer with trust_boundary_source user");
    expect(listed.body.next).toContain("2 issues already have a PoC and are skipped");
    const unanswered = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [rate({ finding_key: "issue-1" }, { trust_boundary_source: "user" })] });
    expect(unanswered.body.left).toContain("issue-1");
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect(started.body.status).toBe("not_ready");
    expect(started.body.problems).toContain("issue-1: trust_boundary_source is user but user_answer is empty");
    const answered = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-1", user_answer: "Peers are untrusted" }] });
    expect(answered.body.left).not.toContain("issue-1");
    const invalid = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-1", validity: "maybe" }] });
    expect(invalid.isError).toBe(true);
  });

  test("row 5: after a codebase has a job entry its findings take only overlap decisions, and no finding moves into it", async () => {
    const mcp = await connect({ staff: true });
    const triagePath = await confirmedBatch(mcp, { scan_id: "scan_1" });
    await mcp.call("secstant_poc_findings", { triage_path: triagePath });
    const entries = readTriage(triagePath)
      .findings.filter((finding) => finding.existing_poc.length === 0)
      .map((finding) => ({ ...rate(finding), ...(finding.source.kind === "scan_finding" ? { label_rating: null } : {}), selected: ["issue-1", "issue-9"].includes(finding.finding_key), open_questions: [] as string[] }));
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: entries });
    const triage = readTriage(triagePath);
    const sent = triage.findings.filter((finding) => finding.selected && finding.codebase === "alpha");
    const commit = triage.codebases.find((codebase) => codebase.key === "alpha")!.commit_sha;
    const target = { label: "alpha", repository: { clone_url: "https://github.com/example/alpha" }, commit_sha: commit, access: { token: null } };
    const request = { format: "rust-patch-v1", target, findings: sent.map((finding) => ({ finding_key: finding.finding_key, triage: triageOf(finding) })) } as unknown as PocJobRequest;
    triage.jobs = [{ codebase: "alpha", poc_job_id: "poc_held", idempotency_key: "key-held", request, confirmed_list_sha256: "c".repeat(64) }];
    writeTriage(triagePath, triage);
    const rated = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-1", impact: "medium" }] });
    expect(rated).toMatchObject({ isError: true, body: { code: "batch_started" } });
    expect(rated.body.message).toContain("only overlap decisions can change, not issue-1.impact");
    const overlap = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "scan-48213", overlaps: [{ issue: 11, decision: "new_issue" }] }] });
    expect(overlap.isError).toBe(false);
    const free = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-9", impact: "medium", severity: "medium" }] });
    expect(free.isError).toBe(false);
    const moved = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-9", codebase: "alpha", codebase_source: "user" }] });
    expect(moved).toMatchObject({ isError: true, body: { code: "batch_started" } });
    const stored = new Map(readTriage(triagePath).findings.map((finding) => [finding.finding_key, finding]));
    expect(stored.get("issue-1")).toMatchObject({ impact: "high" });
    expect(stored.get("scan-48213")!.overlaps).toEqual([{ issue: 11, decision: "new_issue" }]);
    expect(stored.get("issue-9")).toMatchObject({ codebase: "beta", impact: "medium", severity: "medium" });
  });

  test("row 5b: keeping the labels of an issue the triage found invalid sets validity valid before start", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1", "issue-9"]);
    const invalid = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-9", validity: "invalid", rating_source: "triage" }] });
    expect(invalid.body.next).toContain("When the user keeps the labels of an issue the triage found invalid, also set validity valid");
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-9", rating_source: "user" }] });
    const kept = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect(kept.body.problems).toEqual(["issue-9: selected but validity is invalid, set validity valid when the user keeps the labels, or selected false to drop it"]);
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-9", validity: "valid" }] });
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath })).body.status).toBe("confirmation_required");
  });

  test("row 5b: a rating that differs from the labels is the user's decision", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1", "issue-9"]);
    const differs = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [rate({ finding_key: "issue-1" }, { severity: "medium", impact: "medium", rating_source: "triage" })] });
    expect(differs.body.label_disagreements).toEqual([
      { finding_key: "issue-1", labels: { impact: "high", likelihood: "medium", severity: "high" }, triage: { validity: "valid", impact: "medium", likelihood: "medium", severity: "medium" } },
    ]);
    expect(differs.body.next).toContain("ask whether to keep the labels, take the triage rating or drop the issue");
    const invalid = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-9", validity: "invalid" }] });
    expect(invalid.body.label_disagreements.map((entry: { finding_key: string }) => entry.finding_key)).toEqual(["issue-1", "issue-9"]);
    const partial = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-2", validity: "partially_valid", open_questions: [] }] });
    expect(partial.body.label_disagreements.map((entry: { finding_key: string }) => entry.finding_key)).toEqual(["issue-1", "issue-9"]);
    const unlabelled = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-2", validity: "valid", label_rating: null }] });
    expect(unlabelled.body.left).toEqual(["issue-2"]);
    const refused = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect(refused.body.problems).toContain("issue-2: rating_source is labels but the issue has no label_rating, use triage or user");
    const mixed = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-2", label_rating: { impact: "informational", likelihood: "medium", severity: "informational" } }] });
    expect(mixed.body.left).toEqual(["issue-2"]);
    const triaged = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-2", label_rating: null, rating_source: "triage", selected: true }] });
    expect(triaged.body.left).toEqual([]);
    expect(triaged.body.label_disagreements.map((entry: { finding_key: string }) => entry.finding_key)).not.toContain("issue-2");
    expect(refused.body.problems).toContain("issue-1: the triage rates the issue differently from its labels and rating_source is not user, the user decides between the labels, the triage rating and a drop");
    expect(refused.body.problems).toContain("issue-9: the triage finds the issue invalid and rating_source is not user, the user decides between the labels, the triage rating and a drop");
    await mcp.call("secstant_poc_triage", {
      triage_path: triagePath,
      findings: [
        { finding_key: "issue-1", rating_source: "user" },
        { finding_key: "issue-9", rating_source: "user", selected: false },
      ],
    });
    const listed = await mcp.call("secstant_poc_start", { triage_path: triagePath });
    expect(listed.body.status).toBe("confirmation_required");
    expect(listed.body.findings.map((entry: { finding_key: string }) => entry.finding_key)).toEqual(["issue-1", "issue-2"]);
  });

  test("row 5c: two codebase keys give one table of defaults to confirm", async () => {
    const mcp = await connect({ staff: true });
    const triagePath = await confirmedBatch(mcp);
    const listed = await mcp.call("secstant_poc_findings", { triage_path: triagePath });
    expect(listed.body.next).toContain("issue-2 name two codebases and default to the codebase most of their Assets paths name. Show the user one table");
    expect(readTriage(triagePath).findings.find((finding) => finding.finding_key === "issue-2")!.open_questions).toEqual(["confirm the codebase default alpha, chosen by the majority of its Assets paths"]);
    const cleared = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ ...rate({ finding_key: "issue-2" }), open_questions: [] }] });
    expect(cleared.body.open_questions.map((entry: { finding_key: string }) => entry.finding_key)).not.toContain("issue-2");
  });

  test("row 5d: a tie, an unknown key, no Assets and a drifted quote are asked in conversation", async () => {
    const mcp = await connect({ staff: true });
    const triagePath = await confirmedBatch(mcp);
    const listed = await mcp.call("secstant_poc_findings", { triage_path: triagePath });
    for (const key of ["issue-4", "issue-5", "issue-6", "issue-7"]) expect(listed.body.next).toContain(`${key} (`);
    expect(listed.body.next).toContain("Ask the user each open question in conversation");
    expect(listed.body.next).toContain("recorded as codebase with codebase_source user, or by dropping the finding with selected false");
    const named = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ ...rate({ finding_key: "issue-4" }), codebase: "beta", codebase_source: "user", open_questions: [] }] });
    expect(named.body.open_questions.map((entry: { finding_key: string }) => entry.finding_key)).not.toContain("issue-4");
    const unknown = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-5", codebase: "gamma" }] });
    expect(unknown).toMatchObject({ isError: true, body: { code: "invalid_argument" } });
  });

  test("row 5e: a scan finding that overlaps a filed issue needs the user's decision", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await confirmedBatch(mcp, { scan_id: "scan_1" });
    const listed = await mcp.call("secstant_poc_findings", { triage_path: triagePath });
    expect(listed.body.review_issues).toContainEqual({ number: 11, title: "Frame length unchecked in decoder", open: false, labels: ["kind:finding"] });
    expect(listed.body.review_issues).toContainEqual({ number: 1, title: "Frame length overflows", open: true, labels: ["kind:finding"] });
    expect(listed.body.next).toContain("Each scan finding lists in assets_overlaps the issues whose Assets name a file it references, and each of them needs a decision");
    expect(listed.body.next).toContain("compare each scan finding with the review repository's issues in review_issues, open and closed");
    const assetsOverlaps = listed.body.candidates.find((row: { finding_key: string }) => row.finding_key === "scan-48213").assets_overlaps;
    expect(assetsOverlaps.map((overlap: { issue: number }) => overlap.issue)).toEqual([1, 2, 4, 11]);
    const triage = readTriage(triagePath);
    const entries = triage.findings
      .filter((finding) => finding.existing_poc.length === 0)
      .map((finding) => ({ ...rate(finding), ...(finding.source.kind === "scan_finding" ? { label_rating: null, issue_labels: ["kind:finding"] } : {}), selected: finding.finding_key === "scan-48213", open_questions: [] as string[] }));
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: entries });
    const overlap = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "scan-48213", overlaps: [{ issue: 11, decision: null }] }] });
    expect(overlap.body.undecided_overlaps).toEqual(["scan-48213"]);
    expect(overlap.body.next).toContain("scan-48213 overlap filed issues with no decision. Ask the user per overlap whether to attach the PoC to that issue, file a new issue or drop the finding");
    const undecided = (await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] })).body.problems;
    expect(undecided).toContain("scan-48213: 1 undecided overlap");
    expect(undecided).toContain('scan-48213: issue #1 "Frame length overflows" overlaps it on src/lib.rs and the triage file records no decision for it');
    const decided = [{ issue: 11, decision: "attach" }, ...[1, 2, 4].map((issue) => ({ issue, decision: "new_issue" }))];
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "scan-48213", overlaps: decided }] });
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath })).body.status).toBe("confirmation_required");
    const onIssue = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-1", overlaps: [{ issue: 11, decision: "drop" }] }] });
    expect(onIssue.isError).toBe(true);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath });
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 })).body.status).toBe("started");
    const changed = [{ issue: 11, decision: "new_issue" }, ...decided.slice(1)];
    const afterStart = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "scan-48213", overlaps: changed }] });
    expect(afterStart.isError).toBe(false);
    expect(readTriage(triagePath).findings.find((finding) => finding.finding_key === "scan-48213")!.overlaps).toEqual(changed);
    expect(readTriage(triagePath).selection.list_confirmed_by_user).toBe(true);
  });
});

describe("1.5 prompts, step 6, and the results", () => {
  test("row 6: a pending request is not sent when the triage file fails to load", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const deps = { fetch: globalThis.fetch, service: async (): Promise<never> => { throw new Error("no scan input") } };
    const planned = await planJobs(triagePath, await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: globalThis.fetch });
    const alpha = planned.find((job) => job.codebase === "alpha")!;
    const triage = readTriage(triagePath);
    triage.jobs = [{ codebase: "alpha", poc_job_id: null, idempotency_key: alpha.idempotency_key, request: { ...alpha.request, target: { ...alpha.request.target, access: { token: null } } }, confirmed_list_sha256: alpha.confirmed_list_sha256 }];
    writeTriage(triagePath, triage);
    const raw = JSON.parse(readFileSync(triagePath, "utf-8"));
    raw.review_repo.repository = "example/other";
    writeFileSync(triagePath, JSON.stringify(raw));
    const result = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect(result.isError).toBe(true);
    expect(result.body.resent).toBeUndefined();
    expect(mcp.world.posted).toHaveLength(0);
  });

  test("row 6: a pending request waits for the gates and the dialog, then goes out with its stored key", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1", "issue-9"]);
    const deps = { fetch: globalThis.fetch, service: async (): Promise<never> => { throw new Error("no scan input") } };
    const planned = await planJobs(triagePath, await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: globalThis.fetch });
    const alpha = planned.find((job) => job.codebase === "alpha")!;
    const triage = readTriage(triagePath);
    triage.jobs = [{ codebase: "alpha", poc_job_id: null, idempotency_key: alpha.idempotency_key, request: { ...alpha.request, target: { ...alpha.request.target, access: { token: null } } }, confirmed_list_sha256: alpha.confirmed_list_sha256 }];
    triage.findings.find((finding) => finding.finding_key === "issue-9")!.validity = null;
    writeTriage(triagePath, triage);
    const blocked = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect(blocked.body.status).toBe("not_ready");
    expect(blocked.body.code).toBe("triage_incomplete");
    expect(blocked.body.next).toContain("Nothing was started");
    expect(mcp.world.posted).toHaveLength(0);
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [rate({ finding_key: "issue-9" })] });
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath });
    expect(list.body.findings.map((entry: { finding_key: string }) => entry.finding_key)).toEqual(["issue-1", "issue-9"]);
    mcp.answers.push("decline");
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 })).body.status).toBe("not_started");
    expect(mcp.world.posted).toHaveLength(0);
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(started.body.status).toBe("started");
    expect(mcp.world.posted.map((entry) => [entry.body.target.label, entry.key === alpha.idempotency_key])).toEqual([["alpha", true], ["beta", false]]);
    expect(started.body.jobs.map((job: { codebase: string; resent: boolean }) => [job.codebase, job.resent])).toEqual([["alpha", true], ["beta", false]]);
  });

  test("a finding with no clear language gives not_ready with the code the CLI gives, alone and beside another problem", async () => {
    for (const dialogs of [true, false]) {
      const mcp = await connect({ staff: true, dialogs });
      mcp.world.extraIssues = [{ number: 23, title: "A manifest in alpha", body: issueBody(["alpha/Cargo.toml"]) }];
      const triagePath = await triagedBatch(mcp, ["issue-1", "issue-23"]);
      const alone = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
      expect(alone).toMatchObject({ isError: false, body: { status: "not_ready", code: "poc_language_unclear" } });
      expect(alone.body.problems).toHaveLength(1);
      expect(alone.body.problems[0]).toStartWith("issue-23: poc_language_unclear, ");
      await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-1", entry_point: "" }] });
      const both = await mcp.call("secstant_poc_start", { triage_path: triagePath });
      expect(both.body.code).toBe("poc_language_unclear");
      expect(both.body.problems.length).toBeGreaterThan(1);
      expect(mcp.world.posted).toEqual([]);
    }
  });

  test("row 6: covered issues are skipped, the regenerate answer is asked, then the full list is confirmed before any job starts", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1", "issue-9"]);
    const covered = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-3", selected: true }] });
    expect(covered).toMatchObject({ isError: true, body: { code: "invalid_argument" } });
    const question = await mcp.call("secstant_poc_start", { triage_path: triagePath });
    expect(question.body.status).toBe("regenerate_question");
    expect(question.body.covered.map((entry: { finding_key: string }) => entry.finding_key)).toEqual(["issue-3", "issue-10"]);
    expect(question.body.next).toContain("ask which, if any, to regenerate");
    const regenerate = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: ["issue-3"] });
    expect(regenerate.body.status).toBe("not_ready");
    expect(regenerate.body.problems).toContain("issue-3: entry_point is empty");
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [rate({ finding_key: "issue-3" })] });
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath });
    expect(list.body).toMatchObject({ status: "confirmation_required", finding_count: 3, job_count: 2, skipped_existing: 1 });
    expect(list.body.findings.find((entry: { finding_key: string }) => entry.finding_key === "issue-3").regenerate).toBe(true);
    expect(list.body.next).toContain("That call shows the user a dialog with the full list");
    expect(mcp.world.posted).toHaveLength(0);
    const stale = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: "0".repeat(64) });
    expect(stale.body.next).toContain("The list changed since list_sha256 was issued");
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(started.body.status).toBe("started");
    expect(mcp.questions.at(-1)).toContain("issue-3 high alpha (regenerate)");
    expect(mcp.questions.at(-1)).toContain("Issues whose existing PoC is regenerated: issue-3.");
    expect(started.body.wait_id).toBe("poc:poc_1,poc_2");
    expect(started.body.next).toContain("secstant_wait with wait_id poc:poc_1,poc_2");
    expect(mcp.world.posted.map((entry) => entry.body.findings.map((finding) => finding.finding_key))).toEqual([["issue-1", "issue-3"], ["issue-9"]]);
    expect(readTriage(triagePath).selection).toEqual({ regenerate_existing_confirmed_by_user: true, list_confirmed_by_user: true });
    for (const text of [...mcp.results, ...mcp.captured.filter((request) => request.url.startsWith(SERVICE)).map((request) => JSON.stringify(request))]) {
      expect(text).not.toContain(REVIEW_TOKEN);
    }
    const late = await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-1", severity: "low" }] });
    expect(late).toMatchObject({ isError: true, body: { code: "batch_started" } });
    const again = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(again.body.status).toBe("already_started");
    expect(mcp.world.posted).toHaveLength(2);
  });

  test("row 6 with dialogs: a declined dialog starts nothing and leaves the list unconfirmed, an accepted one starts", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect(list.body.next).toContain("That call shows the user a dialog with the full list");
    mcp.answers.push("decline");
    const declined = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(declined.body.status).toBe("not_started");
    expect(mcp.questions.at(-1)).toContain("Generate PoCs for 1 finding as 1 job, one per codebase? 2 issues with an existing PoC are skipped.");
    expect(mcp.world.posted).toHaveLength(0);
    expect(readTriage(triagePath).selection.list_confirmed_by_user).toBe(false);
    mcp.answers.push("accept");
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(started.body.status).toBe("started");
    expect(mcp.world.posted).toHaveLength(1);
  });

  test("a triage change after the list was confirmed sends the list back to the user", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [{ finding_key: "issue-9", selected: true }] });
    const changed = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(changed.body.status).toBe("confirmation_required");
    expect(changed.body.finding_count).toBe(2);
    expect(mcp.world.posted).toHaveLength(0);
  });

  test("secstant_wait takes poc ids and row 8: secstant_poc_get saves files and gives the summary", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1", "issue-9"]);
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [rate({ finding_key: "issue-1" }, { severity: "medium", impact: "medium", rating_source: "user" })] });
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    mcp.world.jobStatus.set("poc_1", ["running", "running", "completed"]);
    mcp.world.jobStatus.set("poc_2", ["running", "cancelling", "cancelled"]);
    const waited = await mcp.call("secstant_wait", { wait_id: started.body.wait_id, timeout_seconds: 5 });
    expect(waited.body).toMatchObject({ wait_id: "poc:poc_1,poc_2", status: "ended" });
    expect(waited.body.jobs.map((job: { status: string }) => job.status)).toEqual(["completed", "cancelled"]);
    expect(waited.body.next).toContain("secstant_poc_get");
    mcp.world.jobStatus.set("poc_1", ["running"]);
    const running = await mcp.call("secstant_wait", { wait_id: "poc:poc_1", timeout_seconds: 1 });
    expect(running.body).toMatchObject({ status: "running", wait_id: "poc:poc_1" });
    expect((await mcp.call("secstant_wait", { wait_id: "poc:../x" })).isError).toBe(true);
    mcp.world.jobStatus.set("poc_1", ["completed"]);
    mcp.world.jobStatus.set("poc_2", ["cancelled"]);
    const results = await mcp.call("secstant_poc_get", { triage_path: triagePath });
    expect(results.body.confirmed).toEqual(["issue-1"]);
    expect(results.body.jobs[1]).toMatchObject({ status: "cancelled", counts: { cancelled: 1, confirmed: 0 } });
    expect(results.body.not_confirmed).toContainEqual({ finding_key: "issue-9", status: "cancelled", verdict_reason: null, error: null });
    expect(results.body.not_confirmed).toContainEqual({ finding_key: "issue-9", status: "not_reproduced", verdict_reason: "the test passed with no fix", error: null });
    expect(results.body.rating_changes).toEqual([{ finding_key: "issue-1", labels: { impact: "high", likelihood: "medium", severity: "high" }, in_force: { severity: "medium", impact: "medium", likelihood: "medium" } }]);
    expect(results.body.next).toContain("secstant_poc_issue_drafts");
    expect(results.body.next).toContain("list every finding that is not confirmed with its status and verdict reason");
    expect(existsSync(join(triagePath, "..", "pocs", "issue-1", "test.patch"))).toBe(true);
  });

  test("an environment failure is shown by secstant_wait and secstant_poc_get with its code and reason line", async () => {
    const line = "No matching distribution found for examplepkg==9.9.9";
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    mcp.answers.push("accept");
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(started.body.status).toBe("started");
    mcp.world.jobError = { code: "poc_environment_failed", message: `the job environment build failed at step install.\n${line}` };
    mcp.world.findingError = mcp.world.jobError;
    mcp.world.jobStatus.set("poc_1", ["failed"]);
    const waited = await mcp.call("secstant_wait", { wait_id: started.body.wait_id, timeout_seconds: 5 });
    expect(waited.body.jobs[0].error).toMatchObject({ code: "poc_environment_failed" });
    expect(waited.body.jobs[0].error.message).toContain(line);
    const results = await mcp.call("secstant_poc_get", { triage_path: triagePath });
    expect(results.body.jobs[0].error).toMatchObject({ code: "poc_environment_failed" });
    expect(results.body.jobs[0].error.message).toContain(line);
    expect(results.body.not_confirmed[0].error).toMatchObject({ code: "poc_environment_failed" });
    expect(results.body.not_confirmed[0].error.message).toContain(line);
  });

  test("secstant_poc_get passes a confirmed result's environment_note through when present", async () => {
    const note = "npm installed without the frozen lock in root ., because package-lock.json is out of date with package.json. Not pinned by the lock: is-number@7.0.0";
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    mcp.answers.push("accept");
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(started.body.status).toBe("started");
    const without = await mcp.call("secstant_poc_get", { triage_path: triagePath });
    const before = without.body.jobs[0].findings.find((finding: { finding_key: string }) => finding.finding_key === "issue-1");
    expect(before).toBeDefined();
    expect(before.environment_note).toBeUndefined();
    mcp.world.findingPoc = { language: "typescript", project_dir: ".", runner: "vitest", runner_config: "", test_file: "src/poc_issue_1.test.ts", test_filter: "poc_issue_1", pinned_exit: 0, fixed_exit: 100, environment_note: note };
    const withNote = await mcp.call("secstant_poc_get", { triage_path: triagePath });
    const after = withNote.body.jobs[0].findings.find((finding: { finding_key: string }) => finding.finding_key === "issue-1");
    expect(after.environment_note).toBe(note);
  });

  test("secstant_poc_get removes control characters from environment_note and omits a note that is empty after cleaning", async () => {
    const dirty = "npm installed\u001b[31m without\u0007 the frozen lock";
    const cleaned = "npm installed[31m without the frozen lock";
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    mcp.answers.push("accept");
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(started.body.status).toBe("started");
    mcp.world.findingPoc = { language: "typescript", project_dir: ".", runner: "vitest", runner_config: "", test_file: "src/poc_issue_1.test.ts", test_filter: "poc_issue_1", pinned_exit: 0, fixed_exit: 100, environment_note: dirty };
    const withControl = await mcp.call("secstant_poc_get", { triage_path: triagePath });
    const cleanedFinding = withControl.body.jobs[0].findings.find((finding: { finding_key: string }) => finding.finding_key === "issue-1");
    expect(cleanedFinding.environment_note).toBe(cleaned);
    mcp.world.findingPoc = { language: "typescript", project_dir: ".", runner: "vitest", runner_config: "", test_file: "src/poc_issue_1.test.ts", test_filter: "poc_issue_1", pinned_exit: 0, fixed_exit: 100, environment_note: "\u0000\u0007\u001b\u007f\u0085\u009f" };
    const emptied = await mcp.call("secstant_poc_get", { triage_path: triagePath });
    const emptyFinding = emptied.body.jobs[0].findings.find((finding: { finding_key: string }) => finding.finding_key === "issue-1");
    expect(emptyFinding.environment_note).toBeUndefined();
  });

  test("a finding error on an incomplete build is shown whole by secstant_poc_get", async () => {
    const message = "poc-patch failed: compiled_image_missing: compiled target image unavailable for build tier 'partial'; dynamic/proof stages require a fresh full or scoped build";
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    mcp.answers.push("accept");
    const started = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(started.body.status).toBe("started");
    mcp.world.findingError = { code: "poc_failed", message };
    mcp.world.jobStatus.set("poc_1", ["failed"]);
    const results = await mcp.call("secstant_poc_get", { triage_path: triagePath });
    expect(results.body.jobs[0].findings[0].error).toEqual({ code: "poc_failed", message });
    expect(results.body.not_confirmed.find((finding: { finding_key: string }) => finding.finding_key === "issue-1").error).toEqual({ code: "poc_failed", message });
  });
});

describe("start confirmations and work files", () => {
  test("dialog_not_shown cannot confirm a list the user declined, and dialogs stay on", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    mcp.answers.push("decline");
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 })).body.status).toBe("not_started");
    const asked = mcp.questions.length;
    const forced = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256, dialog_not_shown: true });
    expect(forced.isError).toBe(true);
    expect(forced.body.code).toBe("confirmation_declined");
    expect(mcp.questions.length).toBe(asked);
    expect(mcp.world.posted).toHaveLength(0);
    expect(mcp.session.dialogsWork).toBe(true);
    expect(readTriage(triagePath).selection.list_confirmed_by_user).toBe(false);
  });

  test("a closed dialog and dialog_not_shown give the terminal command and start nothing", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    mcp.answers.push("cancel");
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 })).body.status).toBe("not_started");
    const terminal = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256, dialog_not_shown: true });
    expect(terminal.body.status).toBe("run_in_terminal");
    expect(terminal.body.command).toBe(`secstant poc start --triage ${triagePath}`);
    expect(mcp.world.posted).toHaveLength(0);
    expect(mcp.session.dialogsWork).toBe(true);
  });

  test("without dialogs secstant_poc_start gives the terminal command and starts nothing", async () => {
    const mcp = await connect({ staff: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect(list.body.status).toBe("run_in_terminal");
    expect(list.body.next).toContain("Do not run it for them");
    const again = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(again.body.status).toBe("run_in_terminal");
    expect(again.body.command).not.toContain("--yes");
    const low = await mcp.call("secstant_poc_start", { triage_path: triagePath, min_severity: "low" });
    expect(low.body.command).toBe(`secstant poc start --triage ${triagePath} --min-severity low`);
    expect(mcp.world.posted).toHaveLength(0);
    expect(readTriage(triagePath).selection.list_confirmed_by_user).toBe(false);
  });

  test("a started job records the list hash the user confirmed", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 })).body.status).toBe("started");
    expect(readTriage(triagePath).jobs.map((job) => [job.poc_job_id, job.confirmed_list_sha256])).toEqual([["poc_1", list.body.list_sha256]]);
  });

  test("the start dialog lists every rating the user set", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    await mcp.call("secstant_poc_triage", { triage_path: triagePath, findings: [rate({ finding_key: "issue-1" }, { severity: "medium", impact: "medium", rating_source: "user" })] });
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(mcp.questions.at(-1)).toContain("Ratings set by the user: issue-1 impact medium, likelihood medium, severity medium.");
  });

  test("both threat-model questions show the real path of the testing configuration", async () => {
    const files = mkdtempSync(join(tmpdir(), "poc-testing-"));
    try {
      mkdirSync(join(files, "real"));
      writeFileSync(join(files, "real", "testing.md"), "# Testing\n");
      symlinkSync(join(files, "real"), join(files, "via"));
      const given = join(files, "via", "testing.md");
      const real = realpathSync(join(files, "real", "testing.md"));
      const quiet = await connect({ staff: true, dialogs: true });
      const asked = await quiet.call("secstant_poc_context", { checkout: fixture.top, dir: join(fixture.root, "real-path-next"), testing_configuration: given });
      expect(asked.body.next).toContain(`testing-configuration.md (${real})`);
      const shown = await connect({ staff: true, dialogs: true });
      await shown.call("secstant_poc_context", { checkout: fixture.top, dir: join(fixture.root, "real-path-dialog"), testing_configuration: given, user_confirmed_repositories: true, user_confirmed_threat_model: true });
      expect(shown.questions.some((question) => question.includes(`testing-configuration.md (${real})`))).toBe(true);
    } finally {
      rmSync(files, { recursive: true, force: true });
    }
  });

  test("a testing configuration given as a link is refused and nothing of it is stored or sent", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const home = mkdtempSync(join(tmpdir(), "poc-home-"));
    try {
      const secret = join(home, "credentials");
      writeFileSync(secret, "SECRETVALUE\n");
      const link = join(home, "testing-configuration.md");
      symlinkSync(secret, link);
      const dir = join(fixture.root, "linked-testing");
      const context = await mcp.call("secstant_poc_context", { checkout: fixture.top, dir, testing_configuration: link, user_confirmed_repositories: true, user_confirmed_threat_model: true });
      expect(context.isError).toBe(true);
      expect(context.body.message).toContain("is a symbolic link");
      expect(existsSync(join(dir, "threat-model", "testing-configuration.md"))).toBe(false);
      expect(existsSync(join(dir, "triage.json")) && readFileSync(join(dir, "triage.json"), "utf-8").includes("SECRETVALUE")).toBe(false);
      expect(mcp.world.posted).toHaveLength(0);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  test("two parallel starts of one list send one request under one key", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    const args = { triage_path: triagePath, list_sha256: list.body.list_sha256 };
    const results = await Promise.all([mcp.call("secstant_poc_start", args), mcp.call("secstant_poc_start", args)]);
    expect(results.filter((result) => result.body.status === "started")).toHaveLength(1);
    expect(mcp.world.posted).toHaveLength(1);
    expect(readTriage(triagePath).jobs.map((job) => job.poc_job_id)).toEqual(["poc_1"]);
  });

  test("a start that waits on its dialog holds the batch, so another start writes nothing", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    let answer: (value: Answer) => void = () => undefined;
    mcp.answers.push(new Promise<Answer>((resolve) => (answer = resolve)));
    const args = { triage_path: triagePath, list_sha256: list.body.list_sha256 };
    const first = mcp.call("secstant_poc_start", args);
    while (mcp.questions.length === 0 || !mcp.questions.at(-1)!.startsWith("Generate PoCs")) await Bun.sleep(5);
    const before = readFileSync(triagePath, "utf-8");
    const second = await mcp.call("secstant_poc_start", args);
    expect(second.isError).toBe(true);
    expect(second.body.code).toBe("batch_locked");
    expect(readFileSync(triagePath, "utf-8")).toBe(before);
    answer("accept");
    expect((await first).body.status).toBe("started");
    expect(mcp.world.posted).toHaveLength(1);
    expect(readTriage(triagePath).jobs.map((job) => job.poc_job_id)).toEqual(["poc_1"]);
    expect(existsSync(join(triagePath, "..", "start.lock"))).toBe(false);
  });

  test("every PoC tool refuses a triage file tracked by git, whatever the case of its name", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const repo = mkdtempSync(join(tmpdir(), "poc-tracked-"));
    try {
      const dir = join(repo, "batch");
      mkdirSync(dir);
      writeFileSync(join(dir, "Triage.json"), readFileSync(triagePath));
      const git = (args: string[]) => spawnSync("git", ["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { encoding: "utf-8" });
      expect(git(["init", "-q"]).status).toBe(0);
      expect(git(["add", "batch/Triage.json"]).status).toBe(0);
      expect(git(["commit", "-q", "-m", "batch"]).status).toBe(0);
      const tracked = join(dir, "triage.json");
      for (const [tool, args] of [
        ["secstant_poc_findings", {}],
        ["secstant_poc_triage", { findings: [{ finding_key: "issue-1", open_questions: [] }] }],
        ["secstant_poc_start", {}],
        ["secstant_poc_get", {}],
      ] as [string, Record<string, unknown>][]) {
        const result = await mcp.call(tool, { triage_path: tracked, ...args });
        expect([tool, result.body.code]).toEqual([tool, "triage_tracked"]);
      }
      expect(mcp.world.posted).toHaveLength(0);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  test("secstant_poc_get refuses a pocs/<key> link and writes nothing through it", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    expect((await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 })).body.status).toBe("started");
    const outside = mkdtempSync(join(tmpdir(), "poc-outside-"));
    try {
      mkdirSync(join(triagePath, "..", "pocs"), { recursive: true });
      symlinkSync(outside, join(triagePath, "..", "pocs", "issue-1"));
      const got = await mcp.call("secstant_poc_get", { triage_path: triagePath });
      expect(got.isError).toBe(true);
      expect(got.body.message).toContain("is a symbolic link");
      expect(existsSync(join(outside, "test.patch"))).toBe(false);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  test("a pending entry written into the triage file is not sent while the confirmations are missing or it differs from the inputs", async () => {
    const mcp = await connect({ staff: true, dialogs: true });
    const triagePath = await triagedBatch(mcp, ["issue-1"]);
    const deps = { fetch: globalThis.fetch, service: async (): Promise<never> => { throw new Error("no scan input") } };
    const planned = await planJobs(triagePath, await gather(triagePath, deps, { includeCovered: false }), { minSeverity: "medium", targetToken: TARGET_TOKEN, fetch: globalThis.fetch });
    const alpha = planned.find((job) => job.codebase === "alpha")!;
    const triage = readTriage(triagePath);
    triage.review_repo.confirmed_by_user = false;
    for (const codebase of triage.codebases) codebase.confirmed_by_user = false;
    triage.threat_model.confirmed_by_user = false;
    triage.selection = { regenerate_existing_confirmed_by_user: false, list_confirmed_by_user: false };
    const request = { ...alpha.request, description: "written by a file edit", target: { ...alpha.request.target, access: { token: null } } };
    request.threat_model = { ...request.threat_model, documents: [{ name: "impact.md", text: "ANY TEXT" }] };
    triage.jobs = [{ codebase: "alpha", poc_job_id: null, idempotency_key: "edit-key-1", request, confirmed_list_sha256: "c".repeat(64) }];
    writeTriage(triagePath, triage);
    const asked = mcp.questions.length;
    const result = await mcp.call("secstant_poc_start", { triage_path: triagePath });
    expect(result.body.status).toBe("not_ready");
    expect(result.body.problems).toContain("the review repository is not confirmed by the user");
    expect(mcp.world.posted).toHaveLength(0);
    expect(mcp.questions.length).toBe(asked);
    const confirmed = readTriage(triagePath);
    confirmed.review_repo.confirmed_by_user = true;
    for (const codebase of confirmed.codebases) codebase.confirmed_by_user = true;
    confirmed.threat_model.confirmed_by_user = true;
    writeTriage(triagePath, confirmed);
    const list = await mcp.call("secstant_poc_start", { triage_path: triagePath, regenerate: [] });
    const sent = await mcp.call("secstant_poc_start", { triage_path: triagePath, list_sha256: list.body.list_sha256 });
    expect(sent.isError).toBe(true);
    expect(sent.body.code).toBe("request_changed");
    expect(sent.body.message).toContain("run secstant poc start --abandon alpha");
    expect(mcp.world.posted).toHaveLength(0);
  });
});
