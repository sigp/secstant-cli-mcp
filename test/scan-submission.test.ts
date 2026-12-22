import { afterEach, beforeEach, expect, spyOn, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { DEFAULT_REQUEST_TIMEOUT_MSEC } from "@modelcontextprotocol/sdk/shared/protocol.js";
import { CallToolResultSchema, ElicitRequestSchema, ErrorCode, McpError, type ElicitResult } from "@modelcontextprotocol/sdk/types.js";
import { CommandInput } from "../src/kernel/framework";
import { HttpTransport } from "../src/kernel/http";
import { ServiceClient } from "../src/service/api";
import { customerGroup } from "../src/service/commands";
import { PRODUCTION_SERVICE_URL, ServiceAuth } from "../src/service/auth";
import { ServiceContext, scanUrl, serviceArguments } from "../src/service/context";
import { knownIdempotencyKey, recallScan, rememberScan, type ResolvedJob } from "../src/service/jobs";
import { DEFAULT_WAIT_SECONDS, registerServiceTools, ServiceSession } from "../src/service/mcp";

const commit = "a".repeat(40);
const target = { repository: "acme/example", scope: ["src"] };
const estimateId = "est_aaaaaaaa-1111-2222-3333-444444444444";
const scanId = "scan_bbbbbbbb-1111-2222-3333-444444444444";
const serviceUrl = "https://fixture.invalid";
const peer = { name: "scan-test", version: "1" };

let client: Client;
let server: McpServer;
let accountId: string;
let requiresEstimate: boolean;
let teams: { id: string; name: string; member: boolean }[];
let estimatePosts: number;
let storedTeams: Map<string, string | null> | null;
let estimateStatus: string;
let replayStatus: string | null;
let attempts: string[];
let submittedEstimateIds: (string | undefined)[];
let accepted: Set<string>;
let refusal: number | undefined;
let beforeAccount: () => Promise<void>;
let afterAccept: (signal: AbortSignal) => Promise<void>;
let history: (path: string, offset: number, signal: AbortSignal) => Promise<Response>;
let restore: () => void;
let statusOverride: (() => Response) | undefined;
let configHome: string;
let previousConfigHome: string | undefined;

beforeEach(async () => {
  statusOverride = undefined;
  previousConfigHome = process.env.XDG_CONFIG_HOME;
  configHome = mkdtempSync(join(tmpdir(), "secstant-scan-"));
  process.env.XDG_CONFIG_HOME = configHome;
  accountId = "account-a";
  requiresEstimate = false;
  teams = [];
  estimatePosts = 0;
  storedTeams = null;
  estimateStatus = "completed";
  replayStatus = "completed";
  attempts = [];
  submittedEstimateIds = [];
  accepted = new Set();
  refusal = undefined;
  beforeAccount = async () => {};
  afterAccept = async () => {};
  history = async () => { throw new Error("unexpected history lookup"); };
  async function fixtureFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const url = new URL(String(input));
    if (url.href === "https://github.com/acme/example/info/refs?service=git-upload-pack") {
      const line = commit + " HEAD\n";
      return new Response((line.length + 4).toString(16).padStart(4, "0") + line + "0000", {
        headers: { "content-type": "application/x-git-upload-pack-advertisement" },
      });
    }
    if (url.origin !== serviceUrl) throw new Error("Unexpected test request: " + url);
    if (init?.method === "GET" && /company\/(scans|estimates)$/.test(url.pathname)) {
      return history(url.pathname, Number(url.searchParams.get("offset")), init.signal!);
    }
    if (statusOverride && /company\/(scans|estimates)\//.test(url.pathname)) return statusOverride();
    if (url.pathname.startsWith("/portal/v1/company/scans/")) {
      return replayStatus
        ? Response.json({ id: url.pathname.split("/").pop(), status: replayStatus, findings: [] })
        : new Response(null, { status: 503 });
    }
    switch (url.pathname) {
      case "/portal/v1/company":
        await beforeAccount();
        return Response.json({ company: { id: accountId, name: "Acme", credits: { estimateRequired: requiresEstimate } } });
      case "/portal/v1/company/units":
        return Response.json({ units: teams });
      case "/portal/v1/company/estimates":
        estimatePosts++;
        return Response.json({ id: estimateId });
      case "/portal/v1/company/estimates/" + estimateId:
        return Response.json({ id: estimateId, status: estimateStatus });
      case "/portal/v1/company/scans": {
        const key = new Headers(init?.headers).get("Idempotency-Key")!;
        const replayed = accepted.has(key);
        attempts.push(key);
        submittedEstimateIds.push(JSON.parse(String(init?.body)).options?.source_estimate_id);
        if (refusal) return new Response(null, { status: refusal });
        accepted.add(key);
        if (storedTeams && !replayed) storedTeams.set(key, JSON.parse(String(init!.body)).options.team_id ?? null);
        await afterAccept(init!.signal!);
        return Response.json({ id: "scan_" + key, replayed, ...(storedTeams ? { team_id: storedTeams.get(key) } : {}) });
      }
      default:
        throw new Error("Unexpected test request: " + url);
    }
  }
  const network = spyOn(globalThis, "fetch").mockImplementation(Object.assign(fixtureFetch, { preconnect: fetch.preconnect }));
  const service = new ServiceClient(new HttpTransport({ baseUrl: serviceUrl, retryBudgetMs: 0 }));
  const context = spyOn(ServiceContext.prototype, "service").mockResolvedValue(service);
  restore = () => {
    context.mockRestore();
    network.mockRestore();
  };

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

async function call(tool: string, args: Record<string, unknown>, signal?: AbortSignal) {
  const reply = CallToolResultSchema.parse(await client.callTool({ name: "secstant_" + tool, arguments: args }, undefined, { signal }));
  const [item] = reply.content;
  if (item.type !== "text" || reply.isError) throw new Error(JSON.stringify(item));
  return JSON.parse(item.text);
}

test("both estimate paths hand back a retry key and honor a caller-supplied key", async () => {
  const quote = await call("estimate_create", { ...target, deep_estimate: true });
  const args = quote.scan_arguments;
  expect(args).toMatchObject({ ...target, ref: commit, estimate_id: estimateId, account_id: accountId });
  expect(args.idempotency_key).toMatch(/^[a-f0-9-]{36}$/);
  requiresEstimate = true;
  await call("estimate_cancel", { estimate_id: quote.estimate_id });
  const pending = await call("scan_start", { ...target, deep_estimate: true });
  expect(pending.status).toBe("estimate_pending");
  expect(pending.scan_arguments.idempotency_key).toBeTruthy();
  expect(pending.scan_arguments.idempotency_key).not.toBe(args.idempotency_key);
  const request = { ...target, deep_estimate: true, idempotency_key: args.idempotency_key };
  await expect(call("scan_start", request)).rejects.toThrow("pending_estimate");
  await call("estimate_cancel", { estimate_id: pending.estimate_id });
  const explicit = await call("scan_start", request);
  expect(explicit.scan_arguments.idempotency_key).toBe(args.idempotency_key);
  expect(attempts).toEqual([]);
});

test("an outstanding estimate blocks prepared scans and allows recovery of a submitted scan", async () => {
  const sent = (await call("scan_start", target)).scan_arguments;
  afterAccept = async () => { throw new Error("lost receipt"); };
  await expect(call("scan_start", sent)).rejects.toThrow("submission_unknown");
  afterAccept = async () => {};
  const prepared = (await call("scan_start", target)).scan_arguments;
  await call("estimate_create", { ...target, deep_estimate: true });
  await expect(call("scan_start", prepared)).rejects.toThrow("pending_estimate");
  expect(attempts).toEqual([sent.idempotency_key]);
  expect(await call("scan_start", sent)).toMatchObject({ replayed: true });
  expect(accepted.size).toBe(1);
});

test("the MCP pending-estimate instructions recover the accepted scan under its original account", async () => {
  const quote = await call("estimate_create", { ...target, deep_estimate: true });
  afterAccept = async () => { throw new Error("lost receipt"); };
  await expect(call("scan_start", quote.scan_arguments)).rejects.toThrow("submission_unknown");
  const reply = await client.callTool({ name: "secstant_estimate_create", arguments: target });
  const [item] = CallToolResultSchema.parse(reply).content;
  if (item.type !== "text") throw new Error("expected pending-estimate error");
  const pending = JSON.parse(item.text);
  expect(pending.code).toBe("pending_estimate");
  expect(pending.scan_arguments).toEqual(quote.scan_arguments);
  const preparedAgain = await call("scan_start", { ...target, estimate_id: estimateId });
  expect(preparedAgain.scan_arguments).toEqual(quote.scan_arguments);
  await expect(call("scan_start", { ...pending.scan_arguments, idempotency_key: crypto.randomUUID() })).rejects.toThrow("pending_estimate");
  refusal = 409;
  await expect(call("scan_start", pending.scan_arguments)).rejects.toThrow();
  refusal = undefined;
  afterAccept = async () => {};
  accountId = "other";
  await expect(call("scan_start", pending.scan_arguments)).rejects.toThrow("account_mismatch");
  accountId = "account-a";
  expect(await call("scan_start", pending.scan_arguments)).toMatchObject({ replayed: true });
  expect(attempts).toEqual(Array(3).fill(quote.scan_arguments.idempotency_key));
  expect(accepted.size).toBe(1);
});

for (const reference of [estimateId.slice(4), estimateId.slice(4, 12)]) {
  test(`MCP recovers a lost receipt for estimate reference ${reference}`, async () => {
    const quote = await call("estimate_create", { ...target, deep_estimate: true });
    history = async () => Response.json({ estimates: [{ id: estimateId }] });
    const args = { ...quote.scan_arguments, estimate_id: reference };
    afterAccept = async () => { throw new Error("lost receipt"); };
    await expect(call("scan_start", args)).rejects.toThrow("submission_unknown");
    const prepared = await call("scan_start", { ...target, estimate_id: reference });
    expect(prepared.scan_arguments).toEqual(quote.scan_arguments);
    afterAccept = async () => {};
    expect(await call("scan_start", args)).toMatchObject({ replayed: true, estimate_id: estimateId });
    expect(submittedEstimateIds).toEqual([estimateId, estimateId]);
    expect(accepted.size).toBe(1);
    expect(await call("estimate_cancel", { estimate_id: estimateId })).toMatchObject({ cancelled: false });
  });
}

test("MCP rejects an ambiguous estimate prefix before submitting a scan", async () => {
  const quote = await call("estimate_create", { ...target, deep_estimate: true });
  history = async () => Response.json({ estimates: [{ id: estimateId }, { id: estimateId.replace("1111", "2222") }] });
  await expect(call("scan_start", { ...quote.scan_arguments, estimate_id: "aaaaaaaa" })).rejects.toThrow("matches multiple estimates");
  expect(attempts).toEqual([]);
});

for (const status of [402, 409]) {
  test(`a first scan refused with ${status} cannot bypass a later pending estimate`, async () => {
    const sent = (await call("scan_start", target)).scan_arguments;
    refusal = status;
    await expect(call("scan_start", sent)).rejects.toThrow();
    refusal = undefined;
    await call("estimate_create", { ...target, deep_estimate: true });
    await expect(call("scan_start", sent)).rejects.toThrow("pending_estimate");
    expect(attempts).toEqual([sent.idempotency_key]);
    expect(accepted.size).toBe(0);
  });
}

test("cancelling during preflight leaves zero submissions, retrying starts one", async () => {
  const ready = await call("scan_start", target);
  expect(ready.status).toBe("ready_to_start");
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  beforeAccount = () => {
    entered.resolve();
    return release.promise;
  };
  const cancel = new AbortController();
  const attempt = call("scan_start", ready.scan_arguments, cancel.signal);
  await entered.promise;
  cancel.abort();
  await expect(attempt).rejects.toThrow();
  release.resolve();
  // Let the cancelled handler finish resolving the repository and account.
  await new Promise<void>((resolve) => setImmediate(resolve));
  expect(attempts).toEqual([]);
  await call("scan_start", ready.scan_arguments);
  expect(attempts).toEqual([ready.scan_arguments.idempotency_key]);
});

test("when the paid POST was accepted before cancellation, the same estimate arguments recover that scan", async () => {
  const quote = await call("estimate_create", { ...target, deep_estimate: true });
  const received = Promise.withResolvers<void>();
  const aborted = Promise.withResolvers<void>();
  afterAccept = async (signal) => {
    received.resolve();
    await new Promise<void>((resolve) => signal.addEventListener("abort", () => resolve(), { once: true }));
    aborted.resolve();
    signal.throwIfAborted();
  };
  const cancel = new AbortController();
  const attempt = call("scan_start", quote.scan_arguments, cancel.signal);
  await received.promise;
  cancel.abort();
  await expect(attempt).rejects.toThrow();
  await aborted.promise;
  afterAccept = async () => {};
  const retry = await call("scan_start", quote.scan_arguments);
  const key = quote.scan_arguments.idempotency_key;
  expect(retry).toMatchObject({ scan_id: "scan_" + key, replayed: true });
  expect(attempts).toEqual([key, key]);
  expect(accepted.size).toBe(1);
});

test("legacy account-bound MCP arguments keep the original team selection", async () => {
  const args = { ...target, ref: commit, account_id: accountId, idempotency_key: crypto.randomUUID() };
  teams = [{ id: "team-1", name: "Core", member: true }];
  for (const saved of [args, { ...args, estimate_id: estimateId }]) {
    await expect(call("scan_start", saved)).rejects.toThrow("team_mismatch");
  }
  expect(attempts).toEqual([]);
  expect((await call("scan_start", { ...target, team: "Core" })).scan_arguments.team).toBe("team-1");
  expect(await call("scan_start", { ...target, account_id: accountId, idempotency_key: crypto.randomUUID(), team: "Core" })).toMatchObject({ team_id: "team-1" });
  teams = [];
  expect(await call("scan_start", args)).toMatchObject({ replayed: false, team_id: null });
});

test("ready_to_start supplies recovery arguments before an accepted reply can be lost", async () => {
  const ready = await call("scan_start", target);
  const key = ready.scan_arguments.idempotency_key;
  expect(ready.recovery_arguments).toEqual({ ...ready.scan_arguments, recover: true });
  expect(ready.next).toContain("recovery_arguments");
  const received = Promise.withResolvers<void>();
  afterAccept = async signal => {
    received.resolve();
    await new Promise<void>(resolve => signal.addEventListener("abort", () => resolve(), { once: true }));
    signal.throwIfAborted();
  };
  const cancel = new AbortController();
  const attempt = call("scan_start", ready.scan_arguments, cancel.signal);
  await received.promise;
  cancel.abort();
  await expect(attempt).rejects.toThrow();
  afterAccept = async () => {};
  requiresEstimate = true;
  expect(await call("scan_start", ready.recovery_arguments)).toMatchObject({ scan_id: "scan_" + key, replayed: true });
  expect(attempts).toEqual([key, key]);
  expect(accepted.size).toBe(1);
  expect(estimatePosts).toBe(0);
  const pending = await call("scan_start", { ...ready.scan_arguments, deep_estimate: true });
  expect(pending.status).toBe("estimate_pending");
  expect(pending.reason).not.toContain("No scan was started");
  expect(estimatePosts).toBe(1);
  expect(attempts).toEqual([key, key]);
});

test("retrying a direct scan after switching accounts does not submit another scan", async () => {
  const ready = await call("scan_start", target);
  const first = await call("scan_start", ready.scan_arguments);
  accountId = "account-b";
  await expect(call("scan_start", ready.scan_arguments)).rejects.toThrow("account_mismatch");
  expect(attempts).toHaveLength(1);
  statusOverride = undefined;
  accountId = "account-a";
  expect(await call("scan_start", ready.scan_arguments)).toMatchObject({ scan_id: first.scan_id, replayed: true });
});

test("a direct caller can supply a key up front or intentionally start a separate scan", async () => {
  const key = crypto.randomUUID();
  const keyed = { ...target, idempotency_key: key };
  const first = await call("scan_start", keyed);
  expect(first).toMatchObject({ idempotency_key: key, replayed: false });
  expect(await call("scan_start", keyed)).toMatchObject({ scan_id: first.scan_id, replayed: true });
  const fresh = await call("scan_start", target);
  expect(fresh.scan_arguments.idempotency_key).not.toBe(key);
  expect((await call("scan_start", fresh.scan_arguments)).scan_id).not.toBe(first.scan_id);
  expect(accepted.size).toBe(2);
});

test("wait returns a resumable handle while processing and a completed quote on the next call", async () => {
  expect(DEFAULT_WAIT_SECONDS * 1000).toBeLessThan(DEFAULT_REQUEST_TIMEOUT_MSEC);
  estimateStatus = "processing";
  const wait_id = "estimate:" + estimateId;
  expect(await call("wait", { wait_id, timeout_seconds: 1 })).toMatchObject({ status: "running", wait_id });
  estimateStatus = "completed";
  expect(await call("wait", { wait_id })).toMatchObject({ status: "completed", wait_id });
});

test("MCP gets and waits use the same short IDs as the CLI", async () => {
  const pages: number[] = [];
  history = async (path, offset) => {
    pages.push(offset);
    return path.endsWith("estimates") ? Response.json({ estimates: [{ id: estimateId }] }) : Response.json({ scans: [{ id: scanId }] });
  };
  for (const [kind, id] of [["scan", scanId], ["estimate", estimateId]]) {
    const prefix = id.split("_")[1].slice(0, 8);
    expect((await call(kind + "_get", { [kind + "_id"]: prefix }))[kind + "_id"]).toBe(id);
    expect(await call("wait", { wait_id: kind + ":" + prefix })).toMatchObject({ wait_id: kind + ":" + id, status: "completed" });
    const listed = pages.length;
    await call(kind + "_get", { [kind + "_id"]: id });
    await call("wait", { wait_id: kind + ":" + id });
    expect(pages).toHaveLength(listed);
  }
  expect(pages).toEqual([0, 0, 0, 0]);
  expect(attempts).toEqual([]);
});

test("MCP refuses ambiguous prefixes across history pages and reports missing IDs", async () => {
  const other = scanId.slice(0, -1) + "5";
  const filler = Array.from({ length: 99 }, (_, i) => ({ id: "scan_00000000-1111-2222-3333-" + String(i).padStart(12, "0") }));
  history = async (_, offset) => Response.json({ scans: offset ? [{ id: other }] : [{ id: scanId }, ...filler] });
  await expect(call("scan_get", { scan_id: "bbbbbbbb" })).rejects.toThrow("matches multiple");
  await expect(call("wait", { wait_id: "scan:aaaaaaaa" })).rejects.toThrow("unknown_id");
});

test("the MCP wait timeout and caller cancellation interrupt history reads", async () => {
  for (const cancel of [false, true]) {
    const started = Promise.withResolvers<void>();
    const stopped = Promise.withResolvers<void>();
    history = async (_, __, signal) => {
      started.resolve();
      await new Promise<void>((resolve) => signal.addEventListener("abort", () => resolve(), { once: true }));
      stopped.resolve();
      throw signal.reason;
    };
    const controller = new AbortController();
    const waiting = call("wait", { wait_id: "estimate:aaaaaaaa", timeout_seconds: cancel ? 30 : 1 }, controller.signal);
    await started.promise;
    if (cancel) controller.abort();
    await expect(waiting).rejects.toThrow(cancel ? undefined : "lookup_timeout");
    await stopped.promise;
  }
});

test("requesting a finding before completion points to the MCP wait handle", async () => {
  statusOverride = () => Response.json({ id: scanId, status: "running" });
  const wait_id = "scan:" + scanId;
  await expect(call("scan_get", { scan_id: scanId, finding: 1 })).rejects.toThrow("secstant_wait with wait_id " + wait_id);
  statusOverride = () => Response.json({ id: scanId, status: "completed", findings: [] });
  expect(await call("wait", { wait_id })).toMatchObject({ wait_id, status: "completed" });
});

async function withDialogs(answer: () => ElicitResult | Promise<ElicitResult>) {
  await client.close();
  await server.close();
  const dialogs: string[] = [];
  const session = new ServiceSession(new CommandInput([], {}));
  server = new McpServer(peer);
  registerServiceTools(server, session);
  client = new Client(peer, { capabilities: { elicitation: {} } });
  client.setRequestHandler(ElicitRequestSchema, ({ params }) => {
    if (!("requestedSchema" in params)) throw new Error("expected a form");
    expect(params.requestedSchema.properties).toEqual({});
    dialogs.push(params.message);
    return answer();
  });
  const [local, remote] = InMemoryTransport.createLinkedPair();
  await server.connect(remote);
  await client.connect(local);
  return { session, dialogs };
}

const accept = (): ElicitResult => ({ action: "accept", content: {} });

test("a paid scan is submitted only after the user accepts the dialog", async () => {
  const { dialogs } = await withDialogs(accept);
  const ready = await call("scan_start", target);
  expect(ready.next).toContain("confirmation dialog");
  expect(dialogs).toEqual([]);
  const started = await call("scan_start", ready.scan_arguments);
  expect(started).toMatchObject({ status: "running", replayed: false });
  expect(dialogs).toHaveLength(1);
  expect(dialogs[0]).toContain("acme/example @ aaaaaaaaaaaa");
  expect(dialogs[0]).toContain("not known without an estimate");
  expect(await call("scan_start", ready.recovery_arguments)).toMatchObject({ replayed: true });
  expect(dialogs).toHaveLength(1);
});

test("declining offers the cost when it is unknown, and the estimate can be cancelled when there is one", async () => {
  await withDialogs(() => ({ action: "decline" }));
  const { scan_arguments } = await call("scan_start", target);
  const unpriced = await call("scan_start", scan_arguments);
  expect(unpriced.reason).toContain("The user declined");
  expect(unpriced.next).toContain("secstant_estimate_create");
  const quote = await call("estimate_create", { ...target, deep_estimate: true });
  const priced = await call("scan_start", quote.scan_arguments);
  expect(priced.next).not.toContain("secstant_estimate_create");
  expect(priced.next).toContain("secstant_estimate_cancel with estimate_id " + estimateId);
  expect(attempts).toEqual([]);
});

test("an unfinished, failed or unreadable estimate starts nothing and shows no dialog", async () => {
  const { dialogs } = await withDialogs(accept);
  requiresEstimate = true;
  estimateStatus = "processing";
  const pending = await call("scan_start", { ...target, deep_estimate: true });
  const early = await call("scan_start", pending.scan_arguments);
  expect(early).toMatchObject({ status: "estimate_pending", wait_id: pending.wait_id, scan_arguments: pending.scan_arguments });
  expect((await call("scan_start", { ...target, estimate_id: estimateId })).status).toBe("estimate_pending");
  estimateStatus = "failed";
  await expect(call("scan_start", pending.scan_arguments)).rejects.toThrow("nothing was submitted or charged");
  statusOverride = () => new Response(null, { status: 404 });
  await expect(call("scan_start", pending.scan_arguments)).rejects.toThrow();
  expect(dialogs).toEqual([]);
  expect(attempts).toEqual([]);
  statusOverride = undefined;
  estimateStatus = "completed";
  expect(await call("scan_start", pending.scan_arguments)).toMatchObject({ status: "running" });
  expect(dialogs).toHaveLength(1);
  statusOverride = () => new Response(null, { status: 404 });
  expect(await call("scan_start", pending.scan_arguments)).toMatchObject({ replayed: true });
});

for (const [name, answer] of [
  ["declined", () => ({ action: "decline" })],
  ["closed", () => ({ action: "cancel" })],
  ["left unanswered", () => new Promise<ElicitResult>(() => {})],
] as [string, () => ElicitResult | Promise<ElicitResult>][]) {
  test(`after a dialog ${name}, dialog_not_shown starts nothing and returns no command`, async () => {
    const { session, dialogs } = await withDialogs(answer);
    session.answerMs = 50;
    const { scan_arguments } = await call("scan_start", target);
    const early = await call("scan_start", { ...scan_arguments, dialog_not_shown: true });
    expect(early).toMatchObject({ status: "not_started", scan_arguments });
    expect(dialogs).toHaveLength(1);
    expect(early.next).not.toContain("dialog_not_shown");
    const forced = call("scan_start", { ...scan_arguments, dialog_not_shown: true });
    if (name === "declined") {
      await expect(forced).rejects.toThrow("confirmation_declined");
    } else {
      const result = await forced;
      expect(result).toMatchObject({ status: "not_started", scan_arguments });
      expect(result.reason).toContain("already had an answer");
      expect(result).not.toHaveProperty("command");
      expect(JSON.stringify(result)).not.toContain("secstant scan start");
      expect(result.next).toContain("without dialog_not_shown to show the dialog again");
    }
    expect(dialogs).toHaveLength(1);
    expect(attempts).toEqual([]);
    expect(session.dialogsWork).toBe(true);
    expect(await call("scan_start", scan_arguments)).toMatchObject({ status: "not_started" });
    expect(dialogs).toHaveLength(2);
  });
}

test("dialog_not_shown after a closed dialog starts nothing for that key and shows the dialog for a new key", async () => {
  const { session, dialogs } = await withDialogs(() => ({ action: "cancel" }));
  const { scan_arguments } = await call("scan_start", target);
  expect(await call("scan_start", scan_arguments)).toMatchObject({ status: "not_started" });
  const same = await call("scan_start", { ...scan_arguments, dialog_not_shown: true });
  expect(same).toMatchObject({ status: "not_started", scan_arguments });
  expect(same).not.toHaveProperty("command");
  expect(dialogs).toHaveLength(1);
  const fresh = await call("scan_start", { ...scan_arguments, idempotency_key: crypto.randomUUID(), dialog_not_shown: true });
  expect(fresh).toMatchObject({ status: "not_started" });
  expect(fresh).not.toHaveProperty("command");
  expect(dialogs).toHaveLength(2);
  expect(await call("scan_start", { ...target, dialog_not_shown: true })).toMatchObject({ status: "ready_to_start" });
  expect(attempts).toEqual([]);
  expect(session.dialogsWork).toBe(true);
});

test("a client that fails to show the dialog falls back to the conversation", async () => {
  const { dialogs } = await withDialogs(() => { throw new McpError(ErrorCode.MethodNotFound, "no dialogs"); });
  const { scan_arguments } = await call("scan_start", target);
  const fallback = await call("scan_start", scan_arguments);
  expect(fallback).toMatchObject({ status: "confirmation_required", scan_arguments });
  expect(fallback.next).toContain("In the conversation");
  expect(attempts).toEqual([]);
  expect(await call("scan_start", fallback.scan_arguments)).toMatchObject({ status: "running" });
  expect(dialogs).toHaveLength(1);
});

test("cancelling the tool call while the dialog is open submits nothing", async () => {
  const shown = Promise.withResolvers<void>();
  const answer = Promise.withResolvers<ElicitResult>();
  await withDialogs(() => {
    shown.resolve();
    return answer.promise;
  });
  const { scan_arguments } = await call("scan_start", target);
  const cancel = new AbortController();
  const attempt = call("scan_start", scan_arguments, cancel.signal);
  await shown.promise;
  cancel.abort();
  await expect(attempt).rejects.toThrow();
  answer.resolve(accept());
  await new Promise<void>((resolve) => setImmediate(resolve));
  expect(attempts).toEqual([]);
});

test("scans link to their web page only when the address of the web app is known", async () => {
  const previous = process.env.SECSTANT_WEB_URL;
  const page = "https://web.fixture.invalid/scans/";
  try {
    delete process.env.SECSTANT_WEB_URL;
    const unknown = await call("scan_start", (await call("scan_start", target)).scan_arguments);
    expect(unknown.scan_url).toBeUndefined();
    expect(unknown.next).not.toContain("scan_url");
    for (const invalid of ["http://web.fixture.invalid", "not a url"]) {
      process.env.SECSTANT_WEB_URL = invalid;
      expect(scanUrl(serviceUrl, scanId)).toBeNull();
    }
    process.env.SECSTANT_WEB_URL = "https://web.fixture.invalid/";
    const started = await call("scan_start", (await call("scan_start", target)).scan_arguments);
    expect(started.scan_url).toBe(page + started.scan_id);
    expect(started.next).toContain("follow it at scan_url");
    statusOverride = () => Response.json({ id: scanId, status: "running" });
    expect((await call("wait", { wait_id: "scan:" + scanId, timeout_seconds: 1 })).scan_url).toBe(page + scanId);
    completedWith("code");
    expect((await call("wait", { wait_id: "scan:" + scanId })).scan_url).toBe(page + scanId);
    expect((await call("scan_get", { scan_id: scanId })).scan_url).toBe(page + scanId);
    expect(serviceArguments(PRODUCTION_SERVICE_URL)).toEqual([]);
    expect(scanUrl(PRODUCTION_SERVICE_URL, scanId)).toBe("https://secstant.sigmaprime.io/scans/" + scanId);
  } finally {
    if (previous === undefined) delete process.env.SECSTANT_WEB_URL;
    else process.env.SECSTANT_WEB_URL = previous;
  }
});

test("a recovered scan keeps a known start time and never invents one", () => {
  const job = {
    account: { company: { id: accountId } }, repository: { url: "https://github.com/acme/example" }, commitSha: commit, baseSha: null, scope: [], teamId: null,
  } as unknown as ResolvedJob;
  rememberScan(serviceUrl, scanId, job, { replayed: true });
  expect(recallScan(serviceUrl, scanId)).toMatchObject({ id: scanId, commitSha: commit });
  expect(recallScan(serviceUrl, scanId)?.createdAt).toBeUndefined();
  const started = "scan_" + crypto.randomUUID();
  rememberScan(serviceUrl, started, job, { replayed: false });
  const createdAt = recallScan(serviceUrl, started)?.createdAt;
  expect(createdAt).toBeNumber();
  rememberScan(serviceUrl, started, job, { replayed: true });
  expect(recallScan(serviceUrl, started)?.createdAt).toBe(createdAt!);
});

function completedWith(snippet: string) {
  const findings = ["low", "critical", "high"].map((severity) => ({
    title: `${severity} issue`,
    description: "What happens",
    severity,
    details: [{ file_path: "src/a.ts", snippet, explanation: "Why", fix: "Do this" }],
  }));
  statusOverride = () => Response.json({ id: scanId, status: "completed", findings });
}

test("several findings come back in one call, in the order asked for", async () => {
  completedWith("code");
  const brief = await call("scan_get", { scan_id: scanId, findings: [3, 1, 3] });
  expect(brief.findings.map((entry: { number: number; title: string }) => [entry.number, entry.title])).toEqual([[3, "low issue"], [1, "critical issue"]]);
  expect(brief.findings[0].details).toEqual([{ file_path: "src/a.ts", explanation: "Why" }]);
  expect(brief.remaining_findings).toEqual([]);
  const full = await call("scan_get", { scan_id: scanId, findings: [2], detail: "full" });
  expect(full.findings[0]).toMatchObject({ number: 2, details: [{ snippet: "code", fix: "Do this" }] });
  expect(full.next).toBeUndefined();
  await expect(call("scan_get", { scan_id: scanId, findings: [1, 4] })).rejects.toThrow("has no finding 4");
  await expect(call("scan_get", { scan_id: scanId, finding: 1, findings: [2] })).rejects.toThrow("not both");
});

test("a reply over the size limit lists the findings left to read", async () => {
  completedWith("x".repeat(70_000));
  let left = [1, 2, 3];
  const read: number[] = [];
  while (left.length > 0) {
    const reply = await call("scan_get", { scan_id: scanId, findings: left, detail: "full" });
    expect(reply.findings).toHaveLength(1);
    read.push(reply.findings[0].number);
    left = reply.remaining_findings;
  }
  expect(read).toEqual([1, 2, 3]);
});

test("saving findings writes the chosen format and keeps an existing file", async () => {
  completedWith("code");
  const markdown = join(configHome, "findings.md");
  const json = join(configHome, "findings.json");
  expect(await call("findings_save", { scan_id: scanId, path: markdown })).toEqual({ scan_id: scanId, file: markdown, format: "md", findings: 3 });
  expect(readFileSync(markdown, "utf8")).toContain("## 1. critical issue");
  await expect(call("findings_save", { scan_id: scanId, path: markdown, severity: ["high"] })).rejects.toThrow("file_exists");
  expect(readFileSync(markdown, "utf8")).toContain("## 1. critical issue");
  await call("findings_save", { scan_id: scanId, path: markdown, severity: ["high"], overwrite: true });
  expect(readFileSync(markdown, "utf8")).not.toContain("critical issue");
  await call("findings_save", { scan_id: scanId, path: json });
  expect(JSON.parse(readFileSync(json, "utf8"))).toMatchObject({ scan_id: scanId, finding_count: 3 });
  await expect(call("findings_save", { scan_id: scanId, path: "findings.md" })).rejects.toThrow("not an absolute path");
  await expect(call("findings_save", { scan_id: scanId, path: join(configHome, ".bashrc") })).rejects.toThrow("does not end in");
  await expect(call("findings_save", { scan_id: scanId, path: join(configHome, "missing", "a.md") })).rejects.toThrow("does not exist");
  statusOverride = () => Response.json({ id: scanId, status: "running" });
  const early = join(configHome, "early.md");
  await expect(call("findings_save", { scan_id: scanId, path: early })).rejects.toThrow("scan_not_completed");
  expect(existsSync(early)).toBe(false);
});

test("an MCP wait returns the remaining Retry-After when its own deadline expires", async () => {
  statusOverride = () => new Response("{}", { status: 429, headers: { "Retry-After": "120" } });
  const wait_id = "estimate:" + estimateId;
  const result = await call("wait", { wait_id, timeout_seconds: 1 });
  expect(result).toMatchObject({ wait_id, status: "running" });
  expect(result.retry_after_seconds).toBeGreaterThan(115);
  expect(result.retry_after_seconds).toBeLessThanOrEqual(120);
  expect(result.next).toContain(`${result.retry_after_seconds} seconds`);
});

test("a Retry-After beyond the outage budget immediately returns a resumable job", async () => {
  let reads = 0;
  statusOverride = () => {
    reads++;
    return new Response(null, { status: 429, headers: { "Retry-After": "3600" } });
  };
  for (const wait_id of ["scan:" + scanId, "estimate:" + estimateId]) {
    const result = await call("wait", { wait_id, timeout_seconds: 30 });
    expect(result).toMatchObject({ wait_id, status: "running" });
    expect(result.retry_after_seconds).toBeGreaterThanOrEqual(3599);
    expect(result.retry_after_seconds).toBeLessThanOrEqual(3600);
  }
  expect(reads).toBe(2);
});

test("a deadline during credential lookup preserves the wait handle or prefix lookup error", async () => {
  const credentials = Promise.withResolvers<string>();
  const auth = new ServiceAuth(serviceUrl, null, () => { throw Error("unexpected device sign-in"); });
  spyOn(auth, "authorization").mockReturnValue(credentials.promise);
  let reads = 0;
  const service = new ServiceClient(new HttpTransport({ baseUrl: serviceUrl, auth, fetchImplementation: (async () => {
    reads++;
    return Response.json({ id: estimateId, status: "completed" });
  }) as typeof fetch }));
  spyOn(ServiceContext.prototype, "service").mockResolvedValue(service);
  const wait_id = "estimate:" + estimateId;
  try {
    const [full, prefix] = await Promise.all([
      call("wait", { wait_id, timeout_seconds: 1 }),
      call("wait", { wait_id: "estimate:aaaaaaaa", timeout_seconds: 1 }).catch(error => String(error)),
    ]);
    expect(full).toMatchObject({ status: "running", wait_id });
    expect(prefix).toContain("lookup_timeout");
    expect(reads).toBe(0);
  } finally {
    credentials.resolve("Bearer fixture");
  }
  expect(await call("wait", { wait_id })).toMatchObject({ status: "completed", wait_id });
  expect(reads).toBe(1);
});

test("a short MCP wait can leave a shared device sign-in while a longer wait sees the denial", async () => {
  const decline = Promise.withResolvers<void>();
  const bothRefused = Promise.withResolvers<void>();
  let requests = 0;
  let devices = 0;
  const auth = new ServiceAuth(serviceUrl, { waitMs: 45_000, announce() {}, openBrowser: false },
    () => ({ clientId: "fixture", apiUrl: "https://identity.invalid" }), {
      fetch: (async (input) => {
        if (String(input).endsWith("/authorize/device")) {
          devices++;
          return Response.json({ device_code: "device", user_code: "TEST-CODE", verification_uri: "https://identity.invalid/login",
            verification_uri_complete: "https://identity.invalid/login?code=TEST-CODE", expires_in: 300, interval: 0.01 });
        }
        await decline.promise;
        return Response.json({ error: "access_denied" }, { status: 400 });
      }) as typeof fetch,
    });
  const service = new ServiceClient(new HttpTransport({ baseUrl: serviceUrl, auth, fetchImplementation: (async () => {
    if (++requests === 2) bothRefused.resolve();
    return new Response(null, { status: 401 });
  }) as typeof fetch }));
  const original = process.env.XDG_CONFIG_HOME;
  const config = mkdtempSync(join(tmpdir(), "secstant-auth-wait-"));
  process.env.XDG_CONFIG_HOME = config;
  try {
    spyOn(ServiceContext.prototype, "service").mockResolvedValue(service);
    const args = { wait_id: "estimate:aaaaaaaa" };
    const brief = call("wait", { ...args, timeout_seconds: 1 }).catch(error => String(error));
    const longer = call("wait", { ...args, timeout_seconds: 4 }).catch(error => String(error));
    await bothRefused.promise;
    const prompt = await brief;
    expect(prompt).toContain("sign_in_required");
    expect(prompt).toContain("TEST-CODE");
    decline.resolve();
    expect(await longer).toContain("sign_in_denied");
    expect(devices).toBe(1);
    expect(requests).toBe(2);
  } finally {
    decline.resolve();
    if (original === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = original;
    rmSync(config, { recursive: true, force: true });
  }
});

test("CLI replay reports the stored scan status and preserves the ID if status lookup fails", async () => {
  const key = crypto.randomUUID();
  const { scan_id } = await call("scan_start", { ...target, idempotency_key: key });
  const input = new CommandInput([target.repository], { ref: commit, scope: target.scope, json: true, "idempotency-key": key });
  const context = new ServiceContext(input);
  spyOn(context, "info").mockImplementation(() => {});
  const output = spyOn(context, "printJson").mockImplementation(() => {});
  const start = customerGroup.commands.find((command) => command.path.join(" ") === "scan start")!;
  const previous = process.env.XDG_CONFIG_HOME;
  const config = mkdtempSync(join(tmpdir(), "secstant-replay-"));
  process.env.XDG_CONFIG_HOME = config;
  try {
    for (const status of ["completed", "failed", "processing", "awaiting_approval", null]) {
      replayStatus = status;
      await start.run(context, input);
      expect(output.mock.lastCall?.[0]).toMatchObject({ scan_id, replayed: true, status });
    }
    expect(accepted.size).toBe(1);
  } finally {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
    rmSync(config, { recursive: true, force: true });
  }
});

// The fixture derives the account from the bearer on the wire, independently of the stored login.
function switchingSignIn(handle: (path: string, bearer: string, init: RequestInit) => Response | Promise<Response>, initial = "A") {
  let stored = initial;
  let replacement = "B";
  const requests: string[] = [];
  const auth = {
    headers: async () => ({ Authorization: "Bearer " + stored }),
    refused: (response: Response) => response.status === 401,
    recover: async () => { stored = replacement; return true; },
  };
  const transport = new HttpTransport({ baseUrl: serviceUrl, auth, retryBudgetMs: 0, fetchImplementation: (async (input, init) => {
    const path = new URL(String(input)).pathname.slice("/portal/v1/company".length) || "/";
    const bearer = new Headers(init?.headers).get("Authorization")!.slice("Bearer ".length);
    requests.push(`${init?.method} ${path} ${bearer}`);
    return handle(path, bearer, init!);
  }) as typeof fetch });
  spyOn(ServiceContext.prototype, "service").mockResolvedValue(new ServiceClient(transport));
  return {
    requests,
    signIn: (next: string) => { stored = next; },
    refreshTo: (next: string) => { replacement = next; },
  };
}

function company(bearer: string, estimateRequired = false) {
  return Response.json({ company: { id: bearer === "A2" ? "A" : bearer, name: bearer, credits: { estimateRequired } } });
}

for (const tool of ["scan_start", "estimate_create"]) {
  test(`billing identity blocks ${tool} if the stored login changes after team selection`, async () => {
    const fixture = switchingSignIn((path, bearer) => {
      if (path === "/") return company(bearer);
      if (path === "/units") {
        fixture.signIn("B");
        return Response.json({ units: [] });
      }
      return Response.json({ id: tool === "scan_start" ? scanId : estimateId });
    });
    const key = crypto.randomUUID();
    await expect(call(tool, { ...target, idempotency_key: key, deep_estimate: true })).rejects.toThrow("account_mismatch");
    expect(knownIdempotencyKey(serviceUrl, key)).toBe(false);
    expect(fixture.requests).toEqual(["GET / A", "GET /units A", "GET / B"]);
  });
}

for (const replacement of ["A2", "B"]) {
  test(`billing identity verifies ${replacement} after the scan POST receives a 401`, async () => {
    const keys: string[] = [];
    const fixture = switchingSignIn((path, bearer, init) => {
      if (path === "/") {
        // Change the stored login once more between the verification and the resend.
        if (bearer === "A2") fixture.signIn("B");
        return company(bearer);
      }
      if (path === "/units") return Response.json({ units: [] });
      keys.push(new Headers(init.headers).get("Idempotency-Key")!);
      return bearer === "A" ? new Response(null, { status: 401 }) : Response.json({ id: scanId });
    });
    fixture.refreshTo(replacement);
    const key = crypto.randomUUID();
    const result = call("scan_start", { ...target, account_id: "A", idempotency_key: key });
    if (replacement === "A2") {
      expect(await result).toMatchObject({ scan_id: scanId });
      expect(keys).toEqual([key, key]);
      expect(fixture.requests.slice(-2)).toEqual(["GET / A2", "POST /scans A2"]);
    } else {
      await expect(result).rejects.toThrow("account_mismatch");
      expect(keys).toEqual([key]);
      expect(fixture.requests.at(-1)).toBe("GET / B");
    }
  });
}

test("a replayed scan reports the team stored by the service, not one joined since", async () => {
  storedTeams = new Map();
  const key = crypto.randomUUID();
  expect(await call("scan_start", { ...target, idempotency_key: key })).toMatchObject({ replayed: false, team_id: null });
  teams = [{ id: "team-1", name: "Core", member: true }];
  expect(await call("scan_start", { ...target, idempotency_key: key })).toMatchObject({ replayed: true, team_id: null });
  const input = new CommandInput([target.repository], { ref: commit, scope: target.scope, json: true, "idempotency-key": key });
  const context = new ServiceContext(input);
  spyOn(context, "info").mockImplementation(() => {});
  const output = spyOn(context, "printJson").mockImplementation(() => {});
  const start = customerGroup.commands.find((command) => command.path.join(" ") === "scan start")!;
  const previous = process.env.XDG_CONFIG_HOME;
  const config = mkdtempSync(join(tmpdir(), "secstant-replay-team-"));
  process.env.XDG_CONFIG_HOME = config;
  try {
    await start.run(context, input);
    expect(output.mock.lastCall?.[0]).toMatchObject({ replayed: true, team_id: null });
    expect(accepted.size).toBe(1);
  } finally {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
    rmSync(config, { recursive: true, force: true });
  }
});

test("billing identity remembers the credential that succeeded after an initial account 401", async () => {
  let first = true;
  const fixture = switchingSignIn((path, bearer) => {
    if (path === "/") {
      if (first) { first = false; return new Response(null, { status: 401 }); }
      return company(bearer);
    }
    if (path === "/units") {
      fixture.signIn("B");
      return Response.json({ units: [] });
    }
    return Response.json({ id: scanId });
  }, "B");
  fixture.refreshTo("A");
  await expect(call("scan_start", { ...target, account_id: "A", idempotency_key: crypto.randomUUID() })).rejects.toThrow("account_mismatch");
  expect(fixture.requests).toEqual(["GET / B", "GET / A", "GET /units A", "GET / B"]);
});

test("billing identity reports a failed verification GET before any scan submission", async () => {
  const fixture = switchingSignIn((path, bearer) => {
    if (path === "/") return bearer === "A" ? company(bearer)
      : Response.json({ code: "identity_unavailable", message: "Account lookup unavailable" }, { status: 503 });
    if (path === "/units") {
      fixture.signIn("A2");
      return Response.json({ units: [] });
    }
    return Response.json({ id: scanId });
  });
  await expect(call("scan_start", { ...target, idempotency_key: crypto.randomUUID() })).rejects.toThrow("identity_unavailable");
  expect(fixture.requests.some(line => line.startsWith("POST"))).toBe(false);
});

async function cliJob(path: string, input: CommandInput) {
  const context = new ServiceContext(input);
  spyOn(context, "info").mockImplementation(() => {});
  const output = spyOn(context, "printJson").mockImplementation(() => {});
  const command = customerGroup.commands.find(command => command.path.join(" ") === path)!;
  await command.run(context, input);
  return output.mock.lastCall?.[0];
}

test("billing identity survives a required estimate wait and an upgraded estimate show", async () => {
  const previous = process.env.XDG_CONFIG_HOME;
  const config = mkdtempSync(join(tmpdir(), "secstant-billing-"));
  process.env.XDG_CONFIG_HOME = config;
  try {
    const fixture = switchingSignIn((path, bearer) => {
      if (path === "/") return company(bearer, true);
      if (path === "/units") return Response.json({ units: [] });
      if (path === "/estimates") return Response.json({ id: estimateId });
      if (path === "/estimates/" + estimateId) {
        fixture.signIn("B");
        return Response.json({ id: estimateId, status: "completed" });
      }
      return Response.json({ id: scanId });
    });
    const input = new CommandInput([target.repository], { ref: commit, json: true, "deep-estimate": true });
    await expect(cliJob("scan start", input)).rejects.toThrow("account changed");
    expect(fixture.requests.filter(line => line.startsWith("POST"))).toEqual(["POST /estimates A"]);

    const cache = join(config, "secstant", "jobs.json");
    const jobs = JSON.parse(await Bun.file(cache).text());
    delete jobs[serviceUrl][0].accountId;
    await Bun.write(cache, JSON.stringify(jobs));
    fixture.signIn("A");
    const shown = await cliJob("estimate show", new CommandInput([estimateId], { json: true }));
    expect(shown).toMatchObject({ scan_command: expect.stringContaining("--account-id A ") });
  } finally {
    if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previous;
    rmSync(config, { recursive: true, force: true });
  }
});

test("cancellation during billing identity verification leaves zero paid POSTs", async () => {
  const entered = Promise.withResolvers<void>();
  const stopped = Promise.withResolvers<void>();
  const fixture = switchingSignIn(async (path, bearer, init) => {
    if (path === "/units") {
      fixture.signIn("A2");
      return Response.json({ units: [] });
    }
    if (path === "/" && bearer === "A") return company(bearer);
    entered.resolve();
    await new Promise<void>(resolve => init.signal!.addEventListener("abort", () => resolve(), { once: true }));
    stopped.resolve();
    init.signal!.throwIfAborted();
    return company(bearer);
  });
  const cancel = new AbortController();
  const attempt = call("scan_start", { ...target, idempotency_key: crypto.randomUUID() }, cancel.signal);
  await entered.promise;
  cancel.abort();
  await expect(attempt).rejects.toThrow();
  await stopped.promise;
  expect(fixture.requests).toEqual(["GET / A", "GET /units A", "GET / A2"]);
});

test("billing identity refreshes a rejected verification credential before sending the first POST", async () => {
  const fixture = switchingSignIn((path, bearer) => {
    if (path === "/") return bearer === "expired" ? new Response(null, { status: 401 }) : company(bearer);
    if (path === "/units") {
      fixture.signIn("expired");
      return Response.json({ units: [] });
    }
    return Response.json({ id: scanId });
  });
  fixture.refreshTo("A2");
  expect(await call("scan_start", { ...target, idempotency_key: crypto.randomUUID() })).toMatchObject({ scan_id: scanId });
  expect(fixture.requests).toEqual(["GET / A", "GET /units A", "GET / expired", "GET / A2", "POST /scans A2"]);
});
