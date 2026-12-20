import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResultSchema, ElicitRequestSchema, type ElicitResult } from "@modelcontextprotocol/sdk/types.js";
import { CommandInput } from "../src/kernel/framework";
import { ToolError } from "../src/kernel/errors";
import { HttpTransport, SecstantApiError } from "../src/kernel/http";
import { ServiceClient, type AccountResponse, type Requote } from "../src/service/api";
import { customerGroup } from "../src/service/commands";
import { ServiceContext } from "../src/service/context";
import { scanHeld, sendRequoteAnswer, waitForScan } from "../src/service/jobs";
import { registerServiceTools, SERVICE_MCP_INSTRUCTIONS, ServiceSession } from "../src/service/mcp";
import { acceptRefusal, acceptResult, presentRequote, scanListView, scanView } from "../src/service/requote";
import { fixtureCli } from "./fixtures/cli";

const SERVICE = "https://fixture.invalid";
const SCAN_ID = "scan_cccccccc-1111-2222-3333-444444444444";
const HOUR = 60 * 60_000;
// The commands read the real clock, so a fixed date would age past the hold guard.
const NOW = Date.now();
const RECENT = new Date(NOW - HOUR).toISOString();

type Company = AccountResponse["company"];

function company(credits: Partial<NonNullable<Company["credits"]>> | null, limit: number | null = null, permissions = ["scan.read", "scan.create"]): Company {
  return {
    id: "account-a",
    workosOrganisationId: "org",
    name: "Acme",
    portalUrl: "",
    billingUrl: "",
    accountRole: "member",
    permissions,
    scanEstimateCostLimitUsd: limit,
    credits: credits === null ? null : { unitCents: 1000, plan: "team", monthlyCredits: 100, availableCredits: 100, estimateRequired: false, ...credits },
  };
}

function requote(overrides: Requote = {}): Requote {
  return {
    state: "pending",
    outcome: null,
    original_usd: 20,
    deep_usd: 50,
    deep_credits: 5,
    estimate_cost_limit_usd: null,
    requested_at: RECENT,
    decided_at: null,
    answer_pending: false,
    notice: null,
    ...overrides,
  };
}

function heldScan(overrides: Requote = {}) {
  return { id: SCAN_ID, status: "awaiting_approval", estimated_completion_seconds: 1800, credits: null, cost_usd: null, requote: requote(overrides) };
}

describe("presenting a revised estimate", () => {
  test("a credit-billed account sees credits, and what accepting needs beyond the scan's hold", () => {
    const view = presentRequote(requote(), company({ availableCredits: 3 }), NOW);
    expect(view).toMatchObject({ unit: "credits", original: 2, revised: 5, limit: null, can_accept: true, can_answer: true, credits_needed: 3, credits_available: 3, credits_short: false });
    expect(JSON.stringify(view)).not.toContain("usd\":");
  });

  test("credits below the difference to the original estimate block the accept", () => {
    expect(presentRequote(requote(), company({ availableCredits: 2 }), NOW)).toMatchObject({ can_accept: true, credits_needed: 3, credits_short: true });
  });

  test("a hold that may have lapsed needs the whole revised amount", () => {
    const old = requote({ requested_at: new Date(NOW - 23 * HOUR).toISOString() });
    expect(presentRequote(old, company({ availableCredits: 4 }), NOW)).toMatchObject({ credits_needed: 5, credits_short: true });
    expect(presentRequote(old, company({ availableCredits: 5 }), NOW)).toMatchObject({ credits_needed: 5, credits_short: false });
  });

  test("the hold is as old as the scan's submission, not as its requote", () => {
    const at = (hours: number) => new Date(NOW - hours * HOUR).toISOString();
    const short = company({ availableCredits: 3 });
    // Submitted 24.5 hours ago, and 3 hours on the way to the cost check.
    const raw = requote({ requested_at: at(21.5) });
    expect(presentRequote(raw, short, NOW)).toMatchObject({ credits_needed: 3, credits_short: false });
    expect(presentRequote(raw, short, NOW, at(24.5))).toMatchObject({ credits_needed: 5, credits_short: true });
    expect(presentRequote(raw, short, NOW, at(22))).toMatchObject({ credits_needed: 3, credits_short: false });
    for (const unknown of [null, "not a date"]) expect(presentRequote(raw, short, NOW, unknown)).toMatchObject({ credits_needed: 5, credits_short: true, hold_may_have_lapsed: null });
  });

  test("a refusal for credits says what is known of the hold", () => {
    const at = (hours: number) => new Date(NOW - hours * HOUR).toISOString();
    const refusal = (free: number, submitted: string | null) => acceptRefusal(presentRequote(requote(), company({ availableCredits: free }), NOW, submitted));
    expect(refusal(2, at(2))).toBe("Accepting needs 3 credits available and the account has 2. Add credits, then accept.");
    expect(refusal(3, at(24.5))).toBe("The scan's credit hold may have lapsed, so accepting may need up to 5 credits available and the account has 3. Add credits, then accept.");
    expect(refusal(3, null)).toBe("The age of the scan's credit hold could not be read, so accepting may need up to 5 credits available and the account has 3. Try again, or add credits.");
    // Trying again cannot help when even the difference is not covered.
    expect(refusal(2, null)).toEndWith("the account has 2. Add credits, then accept.");
    expect(refusal(3, at(2))).toBeNull();
  });

  test("an accept that reserves nothing more is never blocked by the balance", () => {
    const same = requote({ original_usd: 3, deep_usd: 8, deep_credits: 1 });
    expect(presentRequote(same, company({ availableCredits: -2 }), NOW)).toMatchObject({ original: 1, revised: 1, credits_needed: 0, credits_short: false });
  });

  test("the service's credit count is converted from USD when it is missing", () => {
    expect(presentRequote(requote({ deep_credits: null, deep_usd: 41 }), company({}), NOW)).toMatchObject({ unit: "credits", revised: 5 });
  });

  test("a USD account sees USD and has no balance check", () => {
    expect(presentRequote(requote(), company(null), NOW)).toMatchObject({ unit: "usd", original: 20, revised: 50, can_accept: true, credits_needed: null, credits_short: false });
  });

  test("a revised estimate at or over the scan cost limit cannot be accepted", () => {
    expect(presentRequote(requote({ estimate_cost_limit_usd: 50 }), company(null, 50), NOW)).toMatchObject({ limit: 50, can_accept: false });
    expect(presentRequote(requote({ estimate_cost_limit_usd: 50 }), company({}), NOW)).toMatchObject({ unit: "credits", limit: 5, can_accept: false });
    expect(presentRequote(requote({ estimate_cost_limit_usd: 50.01 }), company(null), NOW)).toMatchObject({ limit: null, can_accept: true });
  });

  test("a missing price, an unstated limit and an unread account all leave the estimate unacceptable", () => {
    expect(presentRequote(requote({ deep_usd: null, deep_credits: null }), company({}), NOW)).toMatchObject({ revised: null, can_accept: false });
    const { estimate_cost_limit_usd: _limit, ...unstated } = requote();
    expect(presentRequote(unstated, company({}), NOW)).toMatchObject({ can_accept: false });
    expect(presentRequote(requote(), null, NOW)).toMatchObject({ unit: null, original: null, revised: null, can_accept: false, can_answer: null });
  });

  test("an estimate with an answer queued cannot be accepted, whoever is billed", () => {
    for (const billed of [company({}), company(null)]) {
      expect(presentRequote(requote({ answer_pending: true }), billed, NOW)).toMatchObject({ answer_pending: true, can_accept: false, can_answer: true });
    }
  });

  test("what became of an accept follows the outcome the service reports", () => {
    const result = (outcome: string | null, status = "completed") => acceptResult({ id: SCAN_ID, status, requote: requote({ outcome }) } as never);
    for (const outcome of ["accepted", "overridden_accepted"]) expect(result(outcome)).toBe("applied");
    // A scan can fail for another reason after its accept was applied.
    expect(result("accepted", "failed")).toBe("applied");
    for (const outcome of ["declined", "overridden_original"]) expect(result(outcome)).toBe("not_applied");
    // The service sets resume_failed before and after it applies an accept.
    expect(result("resume_failed", "failed")).toBe("unconfirmed");
    expect(result(null)).toBe("unconfirmed");
    expect(acceptResult(heldScan() as never)).toBe("not_applied");
  });

  test("a member who cannot start scans cannot answer", () => {
    expect(presentRequote(requote(), company({}, null, ["scan.read"]), NOW).can_answer).toBe(false);
  });

  test("output never carries the service's USD fields", () => {
    const past = { id: SCAN_ID, status: "completed" as const, findings: [], requote: requote({ state: "approved", outcome: "accepted" }) };
    expect(scanView(past).requote).toEqual({ state: "approved", outcome: "accepted", requested_at: RECENT, decided_at: null, answer_pending: false, notice: null });
    const held = heldScan() as never;
    for (const presented of [null, presentRequote(requote(), company(null), NOW), presentRequote(requote(), company({}), NOW)]) {
      const view = scanView(held, presented);
      expect(JSON.stringify(view.requote)).not.toMatch(/_usd"|deep_credits/);
      expect(view.estimated_completion_seconds).toBeUndefined();
    }
    const list = scanListView({ scans: [{ ...heldScan(), completed: false, description: null, created_date: RECENT, team_id: null, initiated_by: { user_id: null, apikey_id: null } } as never], limit: 20, offset: 0 });
    expect(JSON.stringify(list.scans[0].requote)).not.toMatch(/_usd"|deep_credits/);
  });
});

type Reply = (init?: RequestInit) => Response | Promise<Response>;

interface Fixture {
  requests: string[];
  account: Reply;
  scan: Reply[];
  answer: Reply;
  list: Reply;
}

function fixture(): Fixture & { client: ServiceClient } {
  const state: Fixture = {
    requests: [],
    account: () => Response.json({ company: company({ availableCredits: 100 }) }),
    scan: [],
    answer: () => Response.json({ ...heldScan({ answer_pending: true }) }, { status: 202 }),
    list: () => Response.json({ scans: [], limit: 20, offset: 0 }),
  };
  const fetchImplementation = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const path = url.pathname.slice("/portal/v1/company".length);
    state.requests.push(`${init?.method} ${path}${url.search}`);
    if (path === "") return state.account(init);
    if (path === "/scans") return state.list(init);
    if (path === `/scans/${SCAN_ID}`) return (state.scan.length > 1 ? state.scan.shift()! : state.scan[0])(init);
    if (path.startsWith(`/scans/${SCAN_ID}/requote/`)) return state.answer(init);
    throw new Error("Unexpected test request: " + url);
  }) as typeof fetch;
  return Object.assign(state, { client: new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation, retryBudgetMs: 0 })) });
}

const json = (body: unknown, status = 200): Reply => () => Response.json(body, { status });
const held = (overrides: Requote = {}) => json(heldScan(overrides));
const completed = json({ id: SCAN_ID, status: "completed", findings: [], credits: 5, requote: requote({ state: "approved", outcome: "accepted" }) });
const declined = json({ id: SCAN_ID, status: "failed", error: { code: "estimate_not_accepted", message: "adjusted estimate was not accepted" }, requote: requote({ state: "declined", outcome: "declined" }) });
const resumeFailed = json({ id: SCAN_ID, status: "failed", error: { code: "scan_resume_failed", message: "could not be resumed" }, requote: requote({ state: "failed", outcome: "resume_failed" }) });
const posts = (requests: string[]) => requests.filter((request) => request.startsWith("POST"));

describe("waiting for a scan that is held", () => {
  test("the wait ends on a held scan instead of treating its status as an outage", async () => {
    const service = fixture();
    service.scan = [json({ id: SCAN_ID, status: "running" }), held()];
    const outages: unknown[] = [];
    const scan = await waitForScan(service.client, SCAN_ID, { pollMs: 1, onOutage: (error) => outages.push(error) });
    expect(scanHeld(scan)).toBe(true);
    expect(outages).toEqual([]);
  });

  for (const [name, end, status] of [["completes", completed, "completed"], ["fails after a decline", declined, "failed"], ["is held again", held({ notice: "over a limit" }), "awaiting_approval"]] as const) {
    test(`a queued answer is waited on until the scan ${name}`, async () => {
      const service = fixture();
      service.scan = [held({ answer_pending: true }), held({ answer_pending: true }), json({ id: SCAN_ID, status: "processing", requote: requote({ state: "resuming", outcome: "accepted" }) }), end];
      const seen: string[] = [];
      const scan = await waitForScan(service.client, SCAN_ID, { pollMs: 1, onPoll: (value) => seen.push(value.status) });
      expect(scan.status).toBe(status);
      expect(seen.slice(0, 2)).toEqual(["awaiting_approval", "awaiting_approval"]);
    });
  }
});

describe("sending an answer", () => {
  test("a 202 is a queued answer and the request is sent once", async () => {
    const service = fixture();
    const sent = await sendRequoteAnswer(service.client, SCAN_ID, "accept");
    expect(sent).toMatchObject({ outcome: "queued", scan: { status: "awaiting_approval", requote: { answer_pending: true } } });
    expect(service.requests).toEqual([`POST /scans/${SCAN_ID}/requote/accept`]);
  });

  for (const code of ["estimate_cost_limit", "requote_price_unavailable"]) {
    test(`a ${code} refusal reads the scan again and never quotes the service's USD figure`, async () => {
      const service = fixture();
      service.answer = json({ error: { code, message: "The estimated scan cost must be below $40.00 USD." } }, 422);
      service.scan = [held()];
      const sent = await sendRequoteAnswer(service.client, SCAN_ID, "accept");
      expect(sent.outcome).toBe("refused");
      expect(sent).toMatchObject({ scan: { status: "awaiting_approval" } });
      expect((sent as { reason: string }).reason).not.toContain("$");
    });
  }

  test("a 409, a lost response and a non-JSON receipt are unconfirmed and report the scan as read afterwards", async () => {
    const replies: Reply[] = [
      json({ error: { code: "not_awaiting_approval", message: "no" } }, 409),
      () => { throw new Error("socket closed"); },
      json({ error: { code: "internal_error", message: "boom" } }, 500),
      () => new Response("<html>"),
    ];
    for (const reply of replies) {
      const service = fixture();
      service.answer = reply;
      service.scan = [held({ answer_pending: true })];
      const sent = await sendRequoteAnswer(service.client, SCAN_ID, "decline");
      expect(sent).toMatchObject({ outcome: "unconfirmed", scan: { requote: { answer_pending: true } } });
      expect(posts(service.requests)).toHaveLength(1);
    }
  });

  test("a denial is not an unknown outcome", async () => {
    const service = fixture();
    service.answer = json({ error: { code: "forbidden", message: "no" } }, 403);
    await expect(sendRequoteAnswer(service.client, SCAN_ID, "accept")).rejects.toBeInstanceOf(SecstantApiError);
    expect(service.requests).toHaveLength(1);
  });

  test("an unknown outcome with an unreadable scan says so", async () => {
    const service = fixture();
    service.answer = () => { throw new Error("socket closed"); };
    service.scan = [json({}, 500)];
    await expect(sendRequoteAnswer(service.client, SCAN_ID, "accept")).rejects.toMatchObject({ code: "answer_unknown" });
  });
});

describe("commands and tools", () => {
  let service: ReturnType<typeof fixture>;
  let restore: () => void;
  let configHome: string;
  let previousConfigHome: string | undefined;
  let client: Client;
  let server: McpServer;

  beforeEach(async () => {
    previousConfigHome = process.env.XDG_CONFIG_HOME;
    configHome = mkdtempSync(join(tmpdir(), "secstant-requote-"));
    process.env.XDG_CONFIG_HOME = configHome;
    service = fixture();
    const context = spyOn(ServiceContext.prototype, "service").mockResolvedValue(service.client);
    restore = () => context.mockRestore();
    const peer = { name: "requote-test", version: "1" };
    server = new McpServer(peer);
    registerServiceTools(server, new ServiceSession(new CommandInput([], {})));
    client = new Client(peer);
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await server.connect(remote);
    await client.connect(local);
  });

  afterEach(async () => {
    try {
      await client.close();
      await server.close();
    } finally {
      restore();
      if (previousConfigHome === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = previousConfigHome;
      rmSync(configHome, { recursive: true, force: true });
    }
  });

  async function run(name: string, positionals: string[], options: Record<string, unknown> = {}) {
    const input = new CommandInput(positionals, { json: true, ...options });
    const context = new ServiceContext(input);
    spyOn(context, "info").mockImplementation(() => {});
    const output = spyOn(context, "printJson").mockImplementation(() => {});
    const command = customerGroup.commands.find((candidate) => candidate.path.join(" ") === name)!;
    const outcome = await command.run(context, input).then((code) => ({ code: typeof code === "number" ? code : 0, error: null as unknown }), (error) => ({ code: null, error }));
    return { ...outcome, output: output.mock.lastCall?.[0] as Record<string, any> | undefined };
  }

  function text(name: string, positionals: string[], options: Record<string, unknown> = {}) {
    const input = new CommandInput(positionals, options);
    const context = new ServiceContext(input);
    spyOn(context, "info").mockImplementation(() => {});
    const printed = spyOn(context, "print").mockImplementation(() => {});
    const command = customerGroup.commands.find((candidate) => candidate.path.join(" ") === name)!;
    return command.run(context, input).then((code) => ({ code, text: String(printed.mock.lastCall?.[0] ?? "") }));
  }

  async function call(tool: string, args: Record<string, unknown>) {
    const reply = CallToolResultSchema.parse(await client.callTool({ name: "secstant_" + tool, arguments: args }));
    const [item] = reply.content;
    if (item.type !== "text") throw new Error("Expected text result");
    return { isError: reply.isError === true, body: JSON.parse(item.text) };
  }

  test("scan show prints both prices and the answering commands, and --wait exits 4", async () => {
    service.scan = [held()];
    const shown = await text("scan show", [SCAN_ID]);
    expect(shown.code).toBe(0);
    expect(shown.text).toContain("original estimate  2 credits");
    expect(shown.text).toContain("revised estimate   5 credits");
    expect(shown.text).toContain(`secstant scan accept ${SCAN_ID}`);
    expect(shown.text).toContain(`secstant scan decline ${SCAN_ID}`);
    expect(shown.text).not.toContain("remaining");
    expect(shown.text).not.toContain("$");

    const waited = await run("scan show", [SCAN_ID], { wait: true });
    expect(waited.code).toBe(4);
    expect(waited.output).toMatchObject({ status: "awaiting_approval", requote: { unit: "credits", original: 2, revised: 5, can_accept: true } });
    expect(JSON.stringify(waited.output?.requote)).not.toMatch(/_usd"|deep_credits/);
  });

  test("scan show on a USD account shows USD without the service's fields", async () => {
    service.account = json({ company: company(null) });
    service.scan = [held()];
    const shown = await run("scan show", [SCAN_ID]);
    expect(shown.output?.requote).toMatchObject({ unit: "usd", original: 20, revised: 50 });
    expect(Object.keys(shown.output!.requote).filter((key) => key.endsWith("_usd"))).toEqual([]);
  });

  test("a held scan stays readable when the account cannot be read", async () => {
    service.account = json({ error: { code: "portal_unavailable", message: "down" } }, 503);
    service.scan = [held()];
    const shown = await run("scan show", [SCAN_ID]);
    expect(shown.code).toBe(0);
    expect(shown.output?.requote).toMatchObject({ unit: null, revised: null, can_accept: false });
    expect(JSON.stringify(shown.output?.requote)).not.toMatch(/_usd"/);
  });

  test("a decided requote is shown as its outcome only", async () => {
    service.scan = [completed];
    const shown = await run("scan show", [SCAN_ID]);
    expect(shown.output?.requote).toEqual({ state: "approved", outcome: "accepted", requested_at: RECENT, decided_at: null, answer_pending: false, notice: null });
    expect(service.requests.filter((request) => request === "GET ")).toEqual([]);
  });

  test("findings of a held scan point at the decision, not at a wait that returns at once", async () => {
    service.scan = [held()];
    for (const [name, options] of [["scan findings", {}], ["scan show", { finding: "1" }]] as const) {
      const result = await run(name, [SCAN_ID], options);
      expect(result.error).toMatchObject({ code: "scan_awaiting_approval" });
      expect(String((result.error as Error).message)).not.toContain("--wait");
    }
    const finding = await call("scan_get", { scan_id: SCAN_ID, finding: 1 });
    expect(finding).toMatchObject({ isError: true, body: { code: "scan_awaiting_approval" } });
  });

  test("scan list passes the held status to the service and hides the prices", async () => {
    service.list = json({ scans: [{ ...heldScan(), completed: false, description: "x", created_date: RECENT, team_id: null, initiated_by: {} }], limit: 20, offset: 0 });
    const listed = await run("scan list", [], { status: "awaiting_approval" });
    expect(service.requests[0]).toContain("status=awaiting_approval");
    expect(listed.output?.scans[0]).toMatchObject({ status: "awaiting_approval", requote: { state: "pending", answer_pending: false } });
    expect(JSON.stringify(listed.output?.scans[0].requote)).not.toMatch(/_usd"|deep_credits/);
    const tool = await call("scan_list", { status: "awaiting_approval" });
    expect(tool.body.scans[0].requote).toEqual({ state: "pending", outcome: null, requested_at: RECENT, decided_at: null, answer_pending: false, notice: null });
  });

  test("scan accept queues the answer under the account it read", async () => {
    service.scan = [held()];
    const result = await run("scan accept", [SCAN_ID]);
    expect(result.code).toBe(0);
    expect(result.output).toMatchObject({ answer: "queued", status: "awaiting_approval", requote: { answer_pending: true } });
    expect(service.requests).toEqual(["GET ", `GET /scans/${SCAN_ID}`, `POST /scans/${SCAN_ID}/requote/accept`]);
  });

  test("scan accept sends nothing when the credits do not cover it, and exits 4", async () => {
    service.account = json({ company: company({ availableCredits: 2 }) });
    service.list = json({ scans: [{ ...heldScan(), created_date: RECENT }], limit: 100, offset: 0 });
    service.scan = [held()];
    const result = await run("scan accept", [SCAN_ID]);
    expect(result.code).toBe(4);
    expect(result.output).toMatchObject({ answer: "not_sent", requote: { credits_needed: 3, credits_available: 2, credits_short: true } });
    expect(result.output?.reason).toContain("Add credits");
    expect(posts(service.requests)).toEqual([]);
  });

  test("an accept counts the hold's age from the submission, and looks it up only when that decides", async () => {
    const ago = (hours: number) => new Date(Date.now() - hours * HOUR).toISOString();
    const listed = (created_date: string, id = SCAN_ID) => json({ scans: [{ ...heldScan(), id, created_date }], limit: 100, offset: 0 });
    const lookups = () => service.requests.filter((request) => request.startsWith("GET /scans?"));
    const paused = held({ requested_at: ago(21.5) });
    const accept = { scan_id: SCAN_ID, answer: "accept", revised_amount: 5 };

    service.account = json({ company: company({ availableCredits: 3 }) });
    for (const list of [listed(ago(24.5)), listed(ago(22), "scan_other"), json({ error: { code: "forbidden", message: "no" } }, 403)]) {
      service.requests.length = 0;
      service.list = list;
      service.scan = [paused];
      expect(await run("scan accept", [SCAN_ID])).toMatchObject({ code: 4, output: { answer: "not_sent", requote: { credits_needed: 5, credits_available: 3, credits_short: true } } });
      expect((await call("scan_requote", accept)).body).toMatchObject({ answer: "not_sent", requote: { credits_needed: 5 } });
      expect((await run("scan show", [SCAN_ID])).output?.requote).toMatchObject({ credits_needed: 5, credits_short: true });
      expect(posts(service.requests)).toEqual([]);
    }
    expect(lookups()[0]).toContain("status=awaiting_approval");

    service.requests.length = 0;
    service.list = listed(ago(22));
    expect((await run("scan accept", [SCAN_ID])).output).toMatchObject({ answer: "queued" });
    expect((await call("scan_requote", accept)).body).toMatchObject({ answer: "queued" });
    expect(posts(service.requests)).toHaveLength(2);

    // Credits that do not cover the difference either: the whole shortfall is stated at once.
    service.list = listed(ago(24.5));
    service.account = json({ company: company({ availableCredits: 2 }) });
    const short = await run("scan accept", [SCAN_ID]);
    expect(short).toMatchObject({ code: 4, output: { answer: "not_sent", requote: { credits_needed: 5, credits_available: 2 } } });

    // Credits that cover the whole amount and USD accounts need no lookup.
    service.list = listed(ago(24.5));
    service.requests.length = 0;
    for (const billed of [company({ availableCredits: 5 }), company(null)]) {
      service.account = json({ company: billed });
      await run("scan accept", [SCAN_ID]);
    }
    expect(lookups()).toEqual([]);
    expect(posts(service.requests)).toHaveLength(2);
  });

  test("a lookup that fails asks to try again, and an account problem is reported as one", async () => {
    service.account = json({ company: company({ availableCredits: 3 }) });
    service.scan = [held({ requested_at: new Date().toISOString() })];
    service.list = json({ error: { code: "unavailable", message: "no" } }, 403);
    const refused = await run("scan accept", [SCAN_ID]);
    expect(refused).toMatchObject({ code: 4, output: { answer: "not_sent" } });
    expect(refused.output?.reason).toContain("Try again, or add credits.");

    const listScans = spyOn(ServiceClient.prototype, "listScans").mockRejectedValue(new ToolError("account_mismatch", "The signed-in account changed during this job."));
    try {
      expect((await run("scan accept", [SCAN_ID])).error).toMatchObject({ code: "account_mismatch" });
    } finally {
      listScans.mockRestore();
    }
    expect(posts(service.requests)).toEqual([]);
  });

  test("a wait that ends during the lookup keeps the prices and who may answer", async () => {
    service.account = json({ company: company({ availableCredits: 3 }, null, ["scan.read"]) });
    service.scan = [held({ requested_at: new Date().toISOString() })];
    service.list = (init) => new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
    const result = await call("wait", { wait_id: "scan:" + SCAN_ID, timeout_seconds: 1 });
    expect(result.body).toMatchObject({ status: "awaiting_approval", requote: { unit: "credits", original: 2, revised: 5, can_answer: false } });
    expect(result.body.next).toContain("A member with permission to start scans can answer this estimate.");
  });

  test("scan show does not say that an accept reserves nothing more", async () => {
    service.scan = [held({ original_usd: 45 })];
    const shown = (await text("scan show", [SCAN_ID])).text;
    expect(shown).toContain("original estimate  5 credits");
    expect(shown).not.toContain("reserves no more");
  });

  test("the MCP instructions cover a user who may not answer", () => {
    expect(SERVICE_MCP_INSTRUCTIONS).toContain("When `requote.can_answer` is false");
  });

  test("a member who cannot start scans is not asked for a decision", async () => {
    service.account = json({ company: company({}, null, ["scan.read"]) });
    service.scan = [held()];
    const sentence = "A member with permission to start scans can answer this estimate.";
    for (const result of [await call("scan_get", { scan_id: SCAN_ID }), await call("wait", { wait_id: "scan:" + SCAN_ID, timeout_seconds: 5 })]) {
      expect(result.body).toMatchObject({ status: "awaiting_approval", requote: { can_answer: false, original: 2, revised: 5 } });
      expect(result.body.next).toContain(sentence);
      expect(result.body.next).not.toContain("secstant_scan_requote");
      expect(result.body.next).not.toContain("Let the user decide");
    }
    const shown = (await text("scan show", [SCAN_ID])).text;
    expect(shown).toContain(sentence);
    expect(shown).not.toContain("scan accept");
  });

  test("scan accept sends nothing at the scan cost limit", async () => {
    service.scan = [held({ estimate_cost_limit_usd: 50 })];
    const result = await run("scan accept", [SCAN_ID]);
    expect(result).toMatchObject({ code: 4, output: { answer: "not_sent" } });
    expect(posts(service.requests)).toEqual([]);
  });

  test("scan accept --wait follows the scan to its end, or back to the decision", async () => {
    // The command's wait polls every 15 seconds, so each wait here ends on its first read.
    service.scan = [held(), completed];
    const done = await run("scan accept", [SCAN_ID], { wait: true });
    expect(done).toMatchObject({ code: 0, output: { answer: "applied", status: "completed" } });

    service.scan = [held(), declined];
    const overtaken = await run("scan accept", [SCAN_ID], { wait: true });
    expect(overtaken).toMatchObject({ code: 1, output: { answer: "not_applied", status: "failed" } });

    service.requests.length = 0;
    service.scan = [held(), held({ notice: "Accepting the revised estimate would exceed a monthly spending limit." })];
    const dropped = await run("scan accept", [SCAN_ID], { wait: true });
    expect(dropped).toMatchObject({ code: 4, output: { answer: "not_applied", status: "awaiting_approval" } });
    expect(posts(service.requests)).toHaveLength(1);
  });

  test("scan decline needs no account read and works while the account is unreadable", async () => {
    service.account = json({ error: { code: "portal_unavailable", message: "down" } }, 503);
    service.scan = [held()];
    const result = await run("scan decline", [SCAN_ID]);
    expect(result).toMatchObject({ code: 0, output: { answer: "queued" } });
    expect(service.requests).toEqual([`GET /scans/${SCAN_ID}`, `POST /scans/${SCAN_ID}/requote/decline`]);
  });

  test("answering a scan that is not held, or already answered, sends nothing and exits 1", async () => {
    for (const [reply, code] of [[completed, "not_awaiting_approval"], [held({ answer_pending: true }), "answer_queued"]] as const) {
      service.requests.length = 0;
      service.scan = [reply];
      const result = await run("scan decline", [SCAN_ID]);
      expect(result.error).toMatchObject({ code });
      expect(posts(service.requests)).toEqual([]);
    }
  });

  test("an unconfirmed answer reports the scan, and a dropped one exits 4", async () => {
    service.answer = () => { throw new Error("socket closed"); };
    service.scan = [held(), held({ answer_pending: true })];
    const queued = await run("scan decline", [SCAN_ID]);
    expect(queued).toMatchObject({ code: 1, output: { answer: "unconfirmed", requote: { answer_pending: true } } });

    service.scan = [held(), held()];
    const dropped = await run("scan decline", [SCAN_ID]);
    expect(dropped).toMatchObject({ code: 4, output: { answer: "unconfirmed", status: "awaiting_approval" } });

    service.answer = json({ error: { code: "not_awaiting_approval", message: "no" } }, 409);
    service.scan = [held(), declined];
    const gone = await run("scan decline", [SCAN_ID]);
    expect(gone).toMatchObject({ code: 0, output: { answer: "unconfirmed", status: "failed" } });
  });

  test("an answer that loses to someone else's exits 1 while the scan goes on", async () => {
    const resumed = json({ id: SCAN_ID, status: "processing", requote: requote({ state: "resuming", outcome: "accepted" }) });
    service.answer = json({ error: { code: "not_awaiting_approval", message: "no" } }, 409);
    for (const reply of [resumed, completed]) {
      for (const answer of ["decline", "accept"]) {
        service.scan = [held(), reply];
        expect(await run("scan " + answer, [SCAN_ID])).toMatchObject({ code: 1, output: { answer: "unconfirmed", requote: { outcome: "accepted" } } });
      }
    }
    service.scan = [held(), declined];
    expect(await run("scan accept", [SCAN_ID])).toMatchObject({ code: 1, output: { answer: "unconfirmed", status: "failed" } });
  });

  test("a decline whose scan failed for another reason exits 1", async () => {
    service.answer = json({ error: { code: "not_awaiting_approval", message: "no" } }, 409);
    service.scan = [held(), resumeFailed];
    expect(await run("scan decline", [SCAN_ID])).toMatchObject({ code: 1, output: { answer: "unconfirmed", status: "failed" } });
  });

  test("scan accept --wait says when the accept was not applied, or when the service does not tell", async () => {
    const ended = (outcome: string | null) => json({ id: SCAN_ID, status: "completed", findings: [], credits: 2, requote: requote({ state: "approved", outcome }) });
    for (const [reply, code, answer, note] of [
      [ended("overridden_original"), 0, "not_applied", "The answer was not applied."],
      [ended(null), 1, "unconfirmed", "does not say whether the answer was applied"],
      [resumeFailed, 1, "unconfirmed", "does not say whether the answer was applied"],
      [ended("accepted"), 0, "applied", null],
    ] as const) {
      service.scan = [held(), reply];
      expect(await run("scan accept", [SCAN_ID], { wait: true })).toMatchObject({ code, output: { answer } });
      service.scan = [held(), reply];
      const shown = (await text("scan accept", [SCAN_ID], { wait: true })).text;
      if (note) expect(shown).toContain(note);
      else expect(shown).not.toMatch(/not applied|does not say/);
    }
  });

  test("the MCP tool says when a scan goes on after an answer that lost to another", async () => {
    service.answer = json({ error: { code: "not_awaiting_approval", message: "no" } }, 409);
    service.scan = [held(), json({ id: SCAN_ID, status: "processing", requote: requote({ state: "resuming", outcome: "accepted" }) })];
    const running = await call("scan_requote", { scan_id: SCAN_ID, answer: "decline" });
    expect(running.body).toMatchObject({ answer: "unconfirmed", status: "processing" });
    expect(running.body.next).toContain("may be charged");
    expect(running.body.next).toContain("secstant_wait");

    service.scan = [held(), declined];
    const stopped = await call("scan_requote", { scan_id: SCAN_ID, answer: "decline" });
    expect(stopped.body.next).not.toContain("secstant_wait");
  });

  test("a queued accept says it can take several minutes", async () => {
    service.scan = [held()];
    expect((await text("scan accept", [SCAN_ID])).text).toContain("can take several minutes");
    expect((await call("scan_requote", { scan_id: SCAN_ID, answer: "accept", revised_amount: 5 })).body.next).toContain("can take several minutes");

    service.scan = [held({ answer_pending: true })];
    expect((await text("scan show", [SCAN_ID])).text).toContain("can take several minutes");
    const shown = await call("scan_get", { scan_id: SCAN_ID });
    expect(shown.body).toMatchObject({ requote: { can_accept: false } });
    expect(shown.body.next).toContain("can take several minutes");
  });

  test("a 422 on accept shows the current quote and exits 4", async () => {
    service.answer = json({ error: { code: "estimate_cost_limit", message: "The estimated scan cost must be below $40.00 USD." } }, 422);
    service.scan = [held(), held({ estimate_cost_limit_usd: 40 })];
    const result = await run("scan accept", [SCAN_ID]);
    expect(result).toMatchObject({ code: 4, output: { answer: "not_sent", requote: { can_accept: false, limit: 4 } } });
    expect(result.output?.reason).not.toContain("$");
  });

  test("MCP wait and get return a held scan with its prices and what to do", async () => {
    service.scan = [held()];
    for (const result of [await call("wait", { wait_id: "scan:" + SCAN_ID, timeout_seconds: 5 }), await call("scan_get", { scan_id: SCAN_ID })]) {
      expect(result.isError).toBe(false);
      expect(result.body).toMatchObject({ status: "awaiting_approval", estimated_completion_seconds: null, requote: { unit: "credits", original: 2, revised: 5, can_accept: true } });
      expect(result.body.next).toContain("secstant_scan_requote");
      expect(JSON.stringify(result.body.requote)).not.toMatch(/_usd"|deep_credits/);
    }
  });

  test("an MCP wait that times out on a queued answer says so", async () => {
    service.scan = [held({ answer_pending: true })];
    const result = await call("wait", { wait_id: "scan:" + SCAN_ID, timeout_seconds: 1 });
    expect(result.body).toMatchObject({ status: "running", answer_queued: true, estimated_completion_seconds: null });
    expect(result.body.next).toContain("can take several minutes");
  });

  test("the MCP accept needs the revised amount the user saw", async () => {
    service.scan = [held()];
    expect(await call("scan_requote", { scan_id: SCAN_ID, answer: "accept" })).toMatchObject({ isError: true, body: { code: "revised_amount_required" } });
    expect(await call("scan_requote", { scan_id: SCAN_ID, answer: "accept", revised_amount: 4 })).toMatchObject({ isError: true, body: { code: "revised_amount_mismatch", requote: { revised: 5 } } });
    expect(posts(service.requests)).toEqual([]);

    const sent = await call("scan_requote", { scan_id: SCAN_ID, answer: "accept", revised_amount: 5 });
    expect(sent).toMatchObject({ isError: false, body: { answer: "queued", wait_id: "scan:" + SCAN_ID, status: "awaiting_approval" } });
    expect(posts(service.requests)).toEqual([`POST /scans/${SCAN_ID}/requote/accept`]);
  });

  test("the MCP accept is sent only after the user confirms it in the dialog", async () => {
    await client.close();
    await server.close();
    const peer = { name: "requote-test", version: "1" };
    const questions: string[] = [];
    const answers: (ElicitResult["action"] | "fails")[] = ["decline", "cancel", "accept", "fails"];
    server = new McpServer(peer);
    registerServiceTools(server, new ServiceSession(new CommandInput([], {})));
    client = new Client(peer, { capabilities: { elicitation: {} } });
    client.setRequestHandler(ElicitRequestSchema, ({ params }) => {
      questions.push(params.message);
      const action = answers.shift()!;
      if (action === "fails") throw new Error("no dialog");
      return { action };
    });
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await server.connect(remote);
    await client.connect(local);
    service.scan = [held()];
    const accept = { scan_id: SCAN_ID, answer: "accept", revised_amount: 5 };

    expect((await call("scan_get", { scan_id: SCAN_ID })).body.next).toContain("Do not ask them first");
    for (const _ of ["decline", "cancel"]) {
      const kept = await call("scan_requote", accept);
      expect(kept).toMatchObject({ isError: false, body: { answer: "not_sent", status: "awaiting_approval" } });
      expect(kept.body.next).toContain("no answer was sent");
    }
    expect(questions[0]).toContain("Revised estimate: 5 credits.");
    expect((await call("scan_get", { scan_id: SCAN_ID })).body.next).toContain("Let the user decide");
    expect(posts(service.requests)).toEqual([]);

    expect((await call("scan_requote", accept)).body.answer).toBe("queued");
    expect(posts(service.requests)).toHaveLength(1);
    const fallback = await call("scan_requote", accept);
    expect(fallback.body).toMatchObject({ answer: "not_sent", next: expect.stringContaining("Let the user decide") });
    expect(posts(service.requests)).toHaveLength(1);
    expect((await call("scan_requote", accept)).body.answer).toBe("queued");
    expect((await call("scan_requote", { scan_id: SCAN_ID, answer: "decline" })).body.answer).toBe("queued");
    expect(questions).toHaveLength(4);
    expect(posts(service.requests)).toHaveLength(3);
  });

  for (const [name, answer] of [
    ["declined", () => ({ action: "decline" })],
    ["closed", () => ({ action: "cancel" })],
    ["left unanswered", () => new Promise<ElicitResult>(() => {})],
  ] as [string, () => ElicitResult | Promise<ElicitResult>][]) {
    test(`after an accept dialog ${name}, dialog_not_shown sends nothing and returns no command`, async () => {
      await client.close();
      await server.close();
      const peer = { name: "requote-test", version: "1" };
      const session = new ServiceSession(new CommandInput([], {}));
      session.answerMs = 50;
      server = new McpServer(peer);
      registerServiceTools(server, session);
      client = new Client(peer, { capabilities: { elicitation: {} } });
      let asked = 0;
      client.setRequestHandler(ElicitRequestSchema, () => {
        asked += 1;
        return answer();
      });
      const [local, remote] = InMemoryTransport.createLinkedPair();
      await server.connect(remote);
      await client.connect(local);
      service.scan = [held()];
      const accept = { scan_id: SCAN_ID, answer: "accept", revised_amount: 5 };
      const first = await call("scan_requote", accept);
      expect(first.body.answer).toBe("not_sent");
      expect(first.body.next).not.toContain("dialog_not_shown");
      const forced = await call("scan_requote", { ...accept, dialog_not_shown: true });
      const again = await call("scan_requote", { ...accept, dialog_not_shown: true });
      for (const result of [forced, again]) {
        if (name === "declined") {
          expect(result).toMatchObject({ isError: true, body: { code: "confirmation_declined" } });
        } else {
          expect(result.body).toMatchObject({ answer: "not_sent", reason: expect.stringContaining("already had an answer") });
          expect(result.body.next).toContain("without dialog_not_shown to show the dialog again");
        }
        expect(result.body).not.toHaveProperty("command");
        expect(JSON.stringify(result.body)).not.toContain("secstant scan accept");
      }
      expect(asked).toBe(1);
      expect(posts(service.requests)).toEqual([]);
      expect(session.dialogsWork).toBe(true);
      expect((await call("scan_requote", accept)).body.answer).toBe("not_sent");
      expect(asked).toBe(2);
      expect(posts(service.requests)).toEqual([]);
    });
  }

  test("the MCP accept compares USD to the cent", async () => {
    service.account = json({ company: company(null) });
    service.scan = [held({ deep_usd: 49.999 })];
    expect((await call("scan_requote", { scan_id: SCAN_ID, answer: "accept", revised_amount: 50 })).body.answer).toBe("queued");
    expect((await call("scan_requote", { scan_id: SCAN_ID, answer: "accept", revised_amount: 49.9 })).body.code).toBe("revised_amount_mismatch");
  });

  test("the MCP accept sends nothing the credits or the limit cannot cover, and decline stays possible", async () => {
    service.account = json({ company: company({ availableCredits: 0 }) });
    service.scan = [held()];
    const short = await call("scan_requote", { scan_id: SCAN_ID, answer: "accept", revised_amount: 5 });
    expect(short).toMatchObject({ isError: false, body: { answer: "not_sent", status: "awaiting_approval", requote: { credits_short: true } } });
    expect(posts(service.requests)).toEqual([]);

    const declinedNow = await call("scan_requote", { scan_id: SCAN_ID, answer: "decline" });
    expect(declinedNow.body.answer).toBe("queued");
    expect(posts(service.requests)).toEqual([`POST /scans/${SCAN_ID}/requote/decline`]);
  });

  test("the MCP tool reports an answer that is already queued without sending another", async () => {
    service.scan = [held({ answer_pending: true })];
    const result = await call("scan_requote", { scan_id: SCAN_ID, answer: "decline" });
    expect(result).toMatchObject({ isError: false, body: { answer: "not_sent", wait_id: "scan:" + SCAN_ID } });
    expect(posts(service.requests)).toEqual([]);

    service.scan = [completed];
    expect(await call("scan_requote", { scan_id: SCAN_ID, answer: "decline" })).toMatchObject({ isError: true, body: { code: "not_awaiting_approval" } });
  });
});

// The real CLI as a process: the exit code, the printed commands and an interrupted answer.
test("the CLI exits 4 on a held scan, its printed command answers it, and Ctrl-C during the answer says it may have been sent", async () => {
  const home = mkdtempSync(join(tmpdir(), "secstant-requote-cli-"));
  const answers: string[] = [];
  const answering = Promise.withResolvers<void>();
  let stall = false;
  let answered = false;
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === "/portal/v1/company") return Response.json({ company: company({ availableCredits: 100 }) });
      if (request.method === "POST") {
        answers.push(path);
        if (stall) {
          answering.resolve();
          return new Promise<Response>((resolve) => request.signal.addEventListener("abort", () => resolve(new Response(null, { status: 499 }))));
        }
        answered = true;
        return Response.json(heldScan({ answer_pending: true }), { status: 202 });
      }
      if (path.endsWith("/" + SCAN_ID)) return Response.json(heldScan({ answer_pending: answered }));
      return new Response(null, { status: 404 });
    },
  });
  const url = server.url.origin;
  const { run, runPrinted } = fixtureCli(home, { timeout: 4_000 });
  try {
    const waited = run(["scan", "show", SCAN_ID, "--wait", "--json", "--service", url]);
    expect(await waited.exited).toBe(4);
    expect(await new Response(waited.stdout).json()).toMatchObject({ status: "awaiting_approval", requote: { unit: "credits", original: 2, revised: 5 } });

    const shown = run(["scan", "show", SCAN_ID, "--service", url]);
    expect(await shown.exited).toBe(0);
    const lines = (await new Response(shown.stdout).text()).split("\n");
    const command = (name: string) => lines.find((line) => line.includes(`secstant scan ${name} `))!.split("  ").pop()!.trim();
    expect(command("accept")).toBe(`secstant scan accept ${SCAN_ID} --service ${url}`);
    expect(command("decline")).toBe(`secstant scan decline ${SCAN_ID} --service ${url}`);

    stall = true;
    const interrupted = run(["scan", "accept", SCAN_ID, "--service", url]);
    const stderr = new Response(interrupted.stderr).text();
    await Promise.race([answering.promise, interrupted.exited.then(async (code) => { throw new Error(`CLI exited ${code}: ${await stderr}`); })]);
    interrupted.kill("SIGINT");
    expect(await interrupted.exited).toBe(130);
    const hint = await stderr;
    expect(hint).toContain("The answer may have been sent.");
    expect(hint).toContain(`secstant scan show ${SCAN_ID} --service ${url}`);

    stall = false;
    const accepted = runPrinted(command("accept"));
    expect(await accepted.exited).toBe(0);
    expect(await new Response(accepted.stdout).json()).toMatchObject({ answer: "queued", status: "awaiting_approval" });
    expect(answers).toEqual(Array(2).fill(`/portal/v1/company/scans/${SCAN_ID}/requote/accept`));

    const following = run(["scan", "show", SCAN_ID, "--wait", "--service", url]);
    let progress = "";
    const decoder = new TextDecoder();
    for await (const chunk of following.stderr) {
      progress += decoder.decode(chunk, { stream: true });
      if (/applying the answer.*\n/.test(progress)) following.kill("SIGINT");
    }
    await following.exited;
    const progressLines = progress.split("\n");
    expect(progressLines.filter((line) => line === "An accept can take several minutes to apply.")).toHaveLength(1);
    expect(progressLines.find((line) => line.includes("applying the answer"))).toContain("elapsed");

    const again = runPrinted(command("decline"));
    expect(await again.exited).toBe(1);
    expect(answers).toHaveLength(2);
  } finally {
    await server.stop(true);
    rmSync(home, { recursive: true, force: true });
  }
});
