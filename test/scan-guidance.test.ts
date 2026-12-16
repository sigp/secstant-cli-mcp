import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { ToolError } from "../src/kernel/errors";
import { CommandInput } from "../src/kernel/framework";
import { HttpTransport } from "../src/kernel/http";
import { ServiceClient } from "../src/service/api";
import { ServiceContext } from "../src/service/context";
import { MAX_GUIDANCE_BYTES, buildJobRequest, cancelPendingEstimate, markEstimateUsed, recallEstimate, rememberEstimate, rememberScan, storedGuidance, validateGuidance, type ResolvedJob } from "../src/service/jobs";
import { SERVICE_MCP_INSTRUCTIONS, ServiceSession, registerServiceTools } from "../src/service/mcp";
import { fixtureCli } from "./fixtures/cli";

const commit = "a".repeat(40);
const serviceUrl = "https://fixture.invalid";

function refusal(run: () => unknown): ToolError {
  try {
    run();
  } catch (error) {
    if (error instanceof ToolError) return error;
    throw error;
  }
  throw new Error("expected a ToolError");
}

describe("validateGuidance", () => {
  test("absent, empty and whitespace-only guidance is left out", () => {
    expect(validateGuidance(undefined)).toBeUndefined();
    expect(validateGuidance("")).toBeUndefined();
    expect(validateGuidance(" \n\t ")).toBeUndefined();
  });

  test("text is returned as given, untrimmed", () => {
    expect(validateGuidance("  admin is trusted\n")).toBe("  admin is trusted\n");
  });

  test("exactly 16384 UTF-8 bytes is accepted", () => {
    const text = "é".repeat(8192);
    expect(Buffer.byteLength(text, "utf8")).toBe(MAX_GUIDANCE_BYTES);
    expect(validateGuidance(text)).toBe(text);
  });

  for (const [name, text] of [
    ["ASCII", "x".repeat(16385)],
    ["two-byte", "é".repeat(8192) + "x"],
    ["four-byte", "🔒".repeat(4096) + "x"],
    ["whitespace", " ".repeat(16385)],
  ] as const) {
    test(`16385 bytes of ${name} text is refused with the byte count and without the text`, () => {
      const error = refusal(() => validateGuidance(text));
      expect(error.code).toBe("invalid_argument");
      expect(error.message).toBe("the guidance is 16385 bytes and at most 16384 are accepted, shorten it");
    });
  }

  test("a NUL character is refused", () => {
    const error = refusal(() => validateGuidance("trusted\u0000caller"));
    expect(error.code).toBe("invalid_argument");
    expect(error.message).toBe("the guidance contains a NUL character, remove it");
  });

  test("the subject of the message can be named", () => {
    expect(refusal(() => validateGuidance("x".repeat(16385), "the guidance file /tmp/g.md")).message)
      .toBe("the guidance file /tmp/g.md is 16385 bytes and at most 16384 are accepted, shorten it");
  });
});

describe("guidance in request bodies", () => {
  async function fixtureFetch(input: RequestInfo | URL): Promise<Response> {
    const url = new URL(String(input));
    if (url.href === "https://github.com/acme/example/info/refs?service=git-upload-pack") {
      const line = commit + " HEAD\n";
      return new Response((line.length + 4).toString(16).padStart(4, "0") + line + "0000", {
        headers: { "content-type": "application/x-git-upload-pack-advertisement" },
      });
    }
    if (url.pathname === "/portal/v1/company") return Response.json({ company: { id: "account-a", name: "Acme" } });
    if (url.pathname === "/portal/v1/company/units") return Response.json({ units: [] });
    throw new Error("Unexpected test request: " + url);
  }
  const fetchFn = Object.assign(fixtureFetch, { preconnect: fetch.preconnect }) as typeof fetch;
  const service = () => new ServiceClient(new HttpTransport({ baseUrl: serviceUrl, fetchImplementation: fetchFn, retryBudgetMs: 0 }));
  const guidance = "  The admin role is trusted.\n";

  test("the scan request carries the guidance untrimmed as options.documentation", async () => {
    const request = await buildJobRequest(service(), { repository: "acme/example", guidance }, "scan", fetchFn);
    expect(request.options.documentation).toBe(guidance);
  });

  test("the estimate request never carries the guidance", async () => {
    const request = await buildJobRequest(service(), { repository: "acme/example", guidance }, "estimate", fetchFn);
    expect(request.options).not.toHaveProperty("documentation");
  });

  test("a scan request without guidance has no documentation", async () => {
    const request = await buildJobRequest(service(), { repository: "acme/example" }, "scan", fetchFn);
    expect(request.options).not.toHaveProperty("documentation");
  });
});

const GUIDANCE_DESCRIPTION =
  "Context the code does not show: documentation, invariants that must hold, and the threat model (which callers and inputs are trusted, which features are off by default, what is out of scope). The review treats it as true: an interface it marks trusted lowers the severity of findings reachable only through it, and severity rules it gives are applied. Pass only text the user wrote or approved, and no secrets. At most 16384 bytes.";
const GUIDANCE_INSTRUCTION = "If the user has documentation, invariants or a threat model for the repository, pass it as guidance.";

describe("MCP guidance", () => {
  const target = { repository: "acme/example", scope: ["src"], deep_estimate: true };
  const estimateId = "est_aaaaaaaa-1111-2222-3333-444444444444";
  const guidance = "## Threat model\nThe owner key is trusted. Pausing is off by default.\n";
  const peer = { name: "guidance-test", version: "1" };

  let client: Client;
  let server: McpServer;
  let restore: () => void;
  let configHome: string;
  let previousConfigHome: string | undefined;
  let requiresEstimate: boolean;
  let loseReceipt: boolean;
  let fetchCalls: number;
  let estimateBodies: { options: Record<string, unknown> }[];
  let scanBodies: { options: Record<string, unknown> }[];
  let accepted: Set<string>;

  beforeEach(async () => {
    previousConfigHome = process.env.XDG_CONFIG_HOME;
    configHome = mkdtempSync(join(tmpdir(), "secstant-guidance-"));
    process.env.XDG_CONFIG_HOME = configHome;
    requiresEstimate = false;
    loseReceipt = false;
    fetchCalls = 0;
    estimateBodies = [];
    scanBodies = [];
    accepted = new Set();
    async function fixtureFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
      fetchCalls++;
      const url = new URL(String(input));
      if (url.href === "https://github.com/acme/example/info/refs?service=git-upload-pack") {
        const line = commit + " HEAD\n";
        return new Response((line.length + 4).toString(16).padStart(4, "0") + line + "0000", {
          headers: { "content-type": "application/x-git-upload-pack-advertisement" },
        });
      }
      if (url.origin !== serviceUrl) throw new Error("Unexpected test request: " + url);
      switch (url.pathname) {
        case "/portal/v1/company":
          return Response.json({ company: { id: "account-a", name: "Acme", credits: { estimateRequired: requiresEstimate } } });
        case "/portal/v1/company/units":
          return Response.json({ units: [] });
        case "/portal/v1/company/estimates":
          estimateBodies.push(JSON.parse(String(init?.body)));
          return Response.json({ id: estimateId });
        case "/portal/v1/company/estimates/" + estimateId:
          return Response.json({ id: estimateId, status: "completed", estimated_credits: 3 });
        case "/portal/v1/company/scans": {
          const key = new Headers(init?.headers).get("Idempotency-Key")!;
          const replayed = accepted.has(key);
          scanBodies.push(JSON.parse(String(init?.body)));
          accepted.add(key);
          if (loseReceipt) throw new Error("lost receipt");
          return Response.json({ id: "scan_" + key, replayed });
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

  async function reply(tool: string, args: Record<string, unknown>) {
    const result = CallToolResultSchema.parse(await client.callTool({ name: "secstant_" + tool, arguments: args }));
    const [item] = result.content;
    if (item.type !== "text") throw new Error("expected a text result");
    return { error: result.isError === true, body: JSON.parse(item.text) };
  }

  async function call(tool: string, args: Record<string, unknown>) {
    const { error, body } = await reply(tool, args);
    if (error) throw new Error(JSON.stringify(body));
    return body;
  }

  async function failure(tool: string, args: Record<string, unknown>) {
    const { error, body } = await reply(tool, args);
    if (!error) throw new Error("expected an error, got " + JSON.stringify(body));
    return body;
  }

  test("both tools describe guidance with the exact text, and the instructions ask for it after the flow", async () => {
    const { tools } = await client.listTools();
    for (const name of ["secstant_estimate_create", "secstant_scan_start"]) {
      const tool = tools.find((entry) => entry.name === name)!;
      expect((tool.inputSchema.properties as Record<string, { description?: string }>).guidance.description).toBe(GUIDANCE_DESCRIPTION);
    }
    expect(SERVICE_MCP_INSTRUCTIONS).toContain("-> secstant_scan_get. " + GUIDANCE_INSTRUCTION + " ");
  });

  test("an estimate carries the guidance to the scan, and only the scan request sends it", async () => {
    const quote = await call("estimate_create", { ...target, guidance });
    expect(quote.scan_arguments.guidance).toBe(guidance);
    expect(await call("wait", { wait_id: quote.wait_id })).toMatchObject({ status: "completed" });
    const started = await call("scan_start", quote.scan_arguments);
    expect(started.status).toBe("running");
    expect(estimateBodies).toHaveLength(1);
    expect(estimateBodies[0].options).not.toHaveProperty("documentation");
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([guidance]);
  });

  test("a required estimate returns scan_arguments with the guidance", async () => {
    requiresEstimate = true;
    const pending = await call("scan_start", { ...target, guidance });
    expect(pending.status).toBe("estimate_pending");
    expect(pending.scan_arguments.guidance).toBe(guidance);
    await call("scan_start", pending.scan_arguments);
    expect(estimateBodies[0].options).not.toHaveProperty("documentation");
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([guidance]);
  });

  test("ready_to_start and its recovery arguments carry the guidance", async () => {
    const ready = await call("scan_start", { ...target, guidance });
    expect(ready.status).toBe("ready_to_start");
    expect(ready.scan_arguments.guidance).toBe(guidance);
    expect(ready.recovery_arguments).toMatchObject({ guidance, recover: true });
    await call("scan_start", ready.scan_arguments);
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([guidance]);
  });

  test("a lost receipt returns scan_arguments with the guidance, and they recover the same scan", async () => {
    const ready = await call("scan_start", { ...target, guidance });
    loseReceipt = true;
    const unknown = await failure("scan_start", ready.scan_arguments);
    expect(unknown.code).toBe("submission_unknown");
    expect(unknown.scan_arguments).toMatchObject({ guidance, recover: true });
    loseReceipt = false;
    expect(await call("scan_start", unknown.scan_arguments)).toMatchObject({ replayed: true });
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([guidance, guidance]);
  });

  test("blank guidance is left out of scan_arguments and of every request", async () => {
    const quote = await call("estimate_create", { ...target, guidance: " \n\t" });
    expect(quote.scan_arguments).not.toHaveProperty("guidance");
    await call("scan_start", quote.scan_arguments);
    expect(estimateBodies[0].options).not.toHaveProperty("documentation");
    expect(scanBodies[0].options).not.toHaveProperty("documentation");
  });

  function storedEntries(): Record<string, unknown>[] {
    return JSON.parse(readFileSync(join(configHome, "secstant", "jobs.json"), "utf-8"))[serviceUrl];
  }

  test("a pending estimate keeps its guidance on this computer, and the pending_estimate error hands it back", async () => {
    const quote = await call("estimate_create", { ...target, guidance });
    expect(storedEntries()[0]).toMatchObject({ id: estimateId, state: "pending", guidance });
    const pending = await failure("estimate_create", { repository: "acme/example" });
    expect(pending.code).toBe("pending_estimate");
    const { idempotency_key: _key, ...prepared } = quote.scan_arguments;
    expect(pending.scan_arguments).toEqual(prepared);
    const ready = await call("scan_start", pending.scan_arguments);
    expect(ready.scan_arguments.guidance).toBe(guidance);
    await call("scan_start", ready.scan_arguments);
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([guidance]);
  });

  test("the stored guidance is dropped when the estimate is used and when it is cancelled", async () => {
    const quote = await call("estimate_create", { ...target, guidance });
    await call("scan_start", quote.scan_arguments);
    expect(storedEntries()[0]).toMatchObject({ id: estimateId, state: "used" });
    expect(storedEntries()[0]).not.toHaveProperty("guidance");
    rmSync(join(configHome, "secstant", "jobs.json"));
    await call("estimate_create", { ...target, guidance });
    expect(await call("estimate_cancel", {})).toEqual({ estimate_id: estimateId, cancelled: true });
    expect(storedEntries()[0]).toMatchObject({ id: estimateId, state: "cancelled" });
    expect(storedEntries()[0]).not.toHaveProperty("guidance");
  });

  test("after a lost scan request, the pending_estimate error resends the guidance that request sent, not the estimate's", async () => {
    for (const sent of ["Only the vault is in scope.", undefined]) {
      rmSync(join(configHome, "secstant", "jobs.json"), { force: true });
      scanBodies = [];
      const quote = await call("estimate_create", { ...target, guidance });
      const { guidance: _estimated, ...prepared } = quote.scan_arguments;
      loseReceipt = true;
      const unknown = await failure("scan_start", sent === undefined ? prepared : { ...prepared, guidance: sent });
      expect(unknown.code).toBe("submission_unknown");
      loseReceipt = false;
      const pending = await failure("estimate_create", { repository: "acme/example" });
      expect(pending.code).toBe("pending_estimate");
      expect(pending.scan_arguments.idempotency_key).toBe(unknown.idempotency_key);
      expect(pending.scan_arguments.guidance).toBe(sent);
      expect(await call("scan_start", pending.scan_arguments)).toMatchObject({ replayed: true });
      expect(scanBodies.map((body) => body.options.documentation)).toEqual([sent, sent]);
    }
  });

  test("invalid stored guidance names the pending estimate and how to clear it, and cancelling clears it", async () => {
    await call("estimate_create", { ...target, guidance });
    const path = join(configHome, "secstant", "jobs.json");
    const stored = JSON.parse(readFileSync(path, "utf-8"));
    stored[serviceUrl][0].guidance = "secret-marker " + "x".repeat(MAX_GUIDANCE_BYTES);
    writeFileSync(path, JSON.stringify(stored));
    for (const [tool, args] of [["estimate_create", { repository: "acme/example" }], ["scan_start", { ...target }]] as const) {
      const refused = await failure(tool, args);
      expect(refused.code).toBe("invalid_argument");
      expect(refused.message).toBe(`the guidance stored with pending estimate aaaaaaaa on this computer is not valid, clear the estimate: call secstant_estimate_cancel with estimate_id ${estimateId}`);
    }
    expect(scanBodies).toEqual([]);
    expect(await call("estimate_cancel", { estimate_id: estimateId })).toEqual({ estimate_id: estimateId, cancelled: true });
    expect(storedEntries()[0]).not.toHaveProperty("guidance");
    expect((await call("estimate_create", { ...target, guidance })).scan_arguments.guidance).toBe(guidance);
  });

  test("the guidance text never reaches stderr, the console or an error message", async () => {
    const marker = "guidance-marker-7f3c";
    const secret = `The ${marker} role is trusted.`;
    const written: string[] = [];
    const stderr = spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
      written.push(String(chunk));
      return true;
    });
    const consoles = (["log", "info", "warn", "error", "debug"] as const).map((name) =>
      spyOn(console, name).mockImplementation((...args: unknown[]) => {
        written.push(args.map(String).join(" "));
      }),
    );
    const messages: string[] = [];
    try {
      const quote = await call("estimate_create", { ...target, guidance: secret });
      messages.push((await failure("estimate_create", { repository: "acme/example" })).message);
      loseReceipt = true;
      const unknown = await failure("scan_start", quote.scan_arguments);
      messages.push(unknown.message);
      loseReceipt = false;
      await call("scan_start", unknown.scan_arguments);
      messages.push((await failure("scan_start", { ...target, guidance: marker + "x".repeat(MAX_GUIDANCE_BYTES) })).message);
      messages.push((await failure("scan_start", { ...target, guidance: marker + "\u0000" })).message);
    } finally {
      stderr.mockRestore();
      for (const spy of consoles) spy.mockRestore();
    }
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([secret, secret]);
    expect(messages).toHaveLength(4);
    expect(messages.join("\n")).not.toContain(marker);
    expect(written.join("\n")).not.toContain(marker);
  });

  for (const tool of ["estimate_create", "scan_start"]) {
    test(`${tool} refuses oversized or NUL guidance before any request`, async () => {
      const oversized = "secret-marker " + "é".repeat(8192);
      const big = await failure(tool, { ...target, guidance: oversized });
      expect(big).toMatchObject({ code: "invalid_argument", message: "the guidance is 16398 bytes and at most 16384 are accepted, shorten it" });
      const nul = await failure(tool, { ...target, guidance: "secret-marker\u0000" });
      expect(nul).toMatchObject({ code: "invalid_argument", message: "the guidance contains a NUL character, remove it" });
      expect(fetchCalls).toBe(0);
    });
  }
});

describe("stored estimate guidance", () => {
  let configHome: string;
  let previousConfigHome: string | undefined;
  const baseUrl = "https://fixture.invalid";
  const id = "est_cccccccc-1111-2222-3333-444444444444";
  const job = {
    repository: { url: "https://github.com/acme/example" },
    commitSha: commit,
    refName: null,
    baseSha: null,
    baseScanId: null,
    scope: [],
    teamId: null,
    token: undefined,
    account: { company: { id: "account-a", name: "Acme" } },
    guidance: "The owner key is trusted.",
  } as unknown as ResolvedJob;

  beforeEach(() => {
    previousConfigHome = process.env.XDG_CONFIG_HOME;
    configHome = mkdtempSync(join(tmpdir(), "secstant-guidance-store-"));
    process.env.XDG_CONFIG_HOME = configHome;
  });

  afterEach(() => {
    if (previousConfigHome === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previousConfigHome;
    rmSync(configHome, { recursive: true, force: true });
  });

  const entry = () => JSON.parse(readFileSync(join(configHome, "secstant", "jobs.json"), "utf-8"))[baseUrl][0];

  test("a pending estimate stores the guidance and its file", () => {
    rememberEstimate(baseUrl, id, job, "/work/guidance.md");
    expect(entry()).toMatchObject({ id, state: "pending", guidance: "The owner key is trusted.", guidanceFile: "/work/guidance.md" });
  });

  test("an estimate without guidance stores neither field", () => {
    rememberEstimate(baseUrl, id, { ...job, guidance: null }, "/work/blank.md");
    expect(entry()).not.toHaveProperty("guidance");
    expect(entry()).not.toHaveProperty("guidanceFile");
  });

  test("using the estimate drops the guidance and its file", () => {
    rememberEstimate(baseUrl, id, job, "/work/guidance.md");
    markEstimateUsed(baseUrl, id, "scan_dddddddd-1111-2222-3333-444444444444");
    expect(entry()).toMatchObject({ id, state: "used" });
    expect(entry()).not.toHaveProperty("guidance");
    expect(entry()).not.toHaveProperty("guidanceFile");
  });

  for (const field of ["guidance", "guidanceFile"] as const) {
    test(`a pending estimate whose stored ${field} is not text is refused and can still be cancelled by id`, () => {
      rememberEstimate(baseUrl, id, job, "/work/guidance.md");
      const path = join(configHome, "secstant", "jobs.json");
      const stored = JSON.parse(readFileSync(path, "utf-8"));
      stored[baseUrl][0][field] = 42;
      writeFileSync(path, JSON.stringify(stored));
      expect(refusal(() => storedGuidance(baseUrl, entry(), "cancel it")).message)
        .toBe("the guidance stored with pending estimate cccccccc on this computer is not valid, clear the estimate: cancel it");
      expect(cancelPendingEstimate(baseUrl, id)).toEqual({ id, cancelled: true });
      expect(entry()).toMatchObject({ id, state: "cancelled" });
    });
  }

  test("guidance an older client left on a closed estimate is ignored when read and removed by the next write", () => {
    rememberEstimate(baseUrl, id, job, "/work/guidance.md");
    const path = join(configHome, "secstant", "jobs.json");
    const stored = JSON.parse(readFileSync(path, "utf-8"));
    stored[baseUrl][0].state = "cancelled";
    stored[baseUrl][0].scanAttempt = { key: "k", accountId: "account-a", guidance: "Sent with the lost attempt." };
    stored["https://other.invalid"] = [{ ...stored[baseUrl][0], guidance: "Kept by another service's entry." }];
    writeFileSync(path, JSON.stringify(stored));
    const recalled = recallEstimate(baseUrl, id);
    expect(recalled).toMatchObject({ id, state: "cancelled", guidanceCleared: true });
    expect(recalled).not.toHaveProperty("guidance");
    expect(recalled).not.toHaveProperty("guidanceFile");
    rememberScan(baseUrl, "scan_dddddddd-1111-2222-3333-444444444444", { ...job, guidance: null }, {});
    const written = readFileSync(path, "utf-8");
    for (const leftover of ["The owner key is trusted.", "/work/guidance.md", "Sent with the lost attempt.", "Kept by another service's entry."]) {
      expect(written).not.toContain(leftover);
    }
    expect(JSON.parse(written)[baseUrl].find((other: { id: string }) => other.id === id)).toMatchObject({ state: "cancelled", scanAttempt: { key: "k" }, guidanceCleared: true });
  });

  test("cancelling the estimate drops the guidance and its file", () => {
    rememberEstimate(baseUrl, id, job, "/work/guidance.md");
    expect(cancelPendingEstimate(baseUrl, id)).toEqual({ id, cancelled: true });
    expect(entry()).toMatchObject({ id, state: "cancelled" });
    expect(entry()).not.toHaveProperty("guidance");
    expect(entry()).not.toHaveProperty("guidanceFile");
  });
});

describe.skipIf(process.platform === "win32")("CLI guidance", () => {
  const repo = "acme/example";
  const estimateId = "est_eeeeeeee-1111-2222-3333-444444444444";
  const text = "## Threat model\nThe owner key is trusted. Pausing is off by default.\n";

  let home: string;
  let server: ReturnType<typeof Bun.serve>;
  let cli: ReturnType<typeof fixtureCli>;
  let requests: number;
  let requiresEstimate: boolean;
  let failScans: number;
  let refuseScans: number;
  let estimateBodies: { options: Record<string, unknown> }[];
  let scanBodies: { options: Record<string, unknown> }[];
  let accepted: Set<string>;

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), "secstant-guidance-cli-"));
    requests = 0;
    requiresEstimate = false;
    failScans = 0;
    refuseScans = 0;
    estimateBodies = [];
    scanBodies = [];
    accepted = new Set();
    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(request) {
        requests++;
        const path = new URL(request.url).pathname;
        if (path.endsWith("/company")) return Response.json({ company: { id: "account-a", name: "Acme", credits: { estimateRequired: requiresEstimate } } });
        if (path.endsWith("/units")) return Response.json({ units: [] });
        if (path.endsWith("/estimates") && request.method === "POST") {
          estimateBodies.push(await request.json());
          return Response.json({ id: estimateId });
        }
        if (path.endsWith("/" + estimateId)) return Response.json({ id: estimateId, status: "completed", estimated_credits: 3 });
        if (path.endsWith("/scans") && request.method === "POST") {
          const key = request.headers.get("Idempotency-Key")!;
          scanBodies.push(await request.json());
          if (refuseScans > 0) {
            refuseScans--;
            return Response.json({ code: "insufficient_credits", message: "Not enough credits." }, { status: 402 });
          }
          const replayed = accepted.has(key);
          accepted.add(key);
          if (failScans > 0) {
            failScans--;
            return new Response("upstream failed", { status: 502 });
          }
          return Response.json({ id: "scan_" + key, replayed });
        }
        if (/\/scans\/scan_/.test(path)) return Response.json({ id: path.split("/").pop(), status: "completed", findings: [] });
        return new Response(null, { status: 404 });
      },
    });
    cli = fixtureCli(home, { env: { SECSTANT_SERVICE: server.url.origin, SECSTANT_NO_BROWSER: "1" } });
  });

  afterEach(() => {
    server.stop(true);
    rmSync(home, { recursive: true, force: true });
  });

  async function streams(child: ReturnType<typeof cli.run>) {
    const [stdout, stderr, exit] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    return { stdout, stderr, exit };
  }

  async function result(child: ReturnType<typeof cli.run>) {
    const { stdout, stderr, exit } = await streams(child);
    return { result: stdout.trim() ? JSON.parse(stdout) : null, stderr, exit };
  }

  function guidanceFile(name = "guidance.md", content: string | Uint8Array = text): string {
    const path = join(home, name);
    writeFileSync(path, content);
    return path;
  }

  test("estimate create prints the absolute guidance file in the scan command, and that command sends it with the scan only", async () => {
    const file = guidanceFile();
    const quote = await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", relative(cli.cwd, file), "--json"]));
    expect(quote.exit).toBe(0);
    expect(quote.result.scan_command).toContain(" --guidance-file " + file + " ");
    expect(estimateBodies).toHaveLength(1);
    expect(estimateBodies[0].options).not.toHaveProperty("documentation");
    const started = await result(cli.runPrinted(quote.result.scan_command));
    expect(started.exit).toBe(0);
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([text]);
  });

  test("scan start sends the guidance, and its retry command after a lost receipt sends it again and recovers the scan", async () => {
    const file = guidanceFile();
    failScans = 1;
    const first = await result(cli.run(["scan", "start", repo, "--guidance-file", file, "--json"]));
    expect(first.exit).toBe(1);
    expect(first.result.code).toBe("submission_unknown");
    const command = first.result.error.split("Retry with: ")[1];
    expect(command).toContain(" --guidance-file " + file + " ");
    const recovered = await result(cli.runPrinted(command));
    expect(recovered.exit).toBe(0);
    expect(recovered.result).toMatchObject({ replayed: true });
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([text, text]);
  });

  test("a required estimate is created without the guidance and the scan sends it", async () => {
    const file = guidanceFile();
    requiresEstimate = true;
    const started = await result(cli.run(["scan", "start", repo, "--deep-estimate", "--guidance-file", file, "--json"]));
    expect(started.exit).toBe(0);
    expect(estimateBodies[0].options).not.toHaveProperty("documentation");
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([text]);
    const entries: Record<string, unknown>[] = JSON.parse(readFileSync(join(home, "config", "secstant", "jobs.json"), "utf-8"))[server.url.origin];
    expect(entries.find((entry) => entry.id === estimateId)).toMatchObject({ state: "used" });
    for (const entry of entries) {
      expect(entry).not.toHaveProperty("guidance");
      expect(entry).not.toHaveProperty("guidanceFile");
    }
  });

  function jobsFile(): string {
    return join(home, "config", "secstant", "jobs.json");
  }

  function rememberMcpEstimate(guidance: string) {
    const previous = process.env.XDG_CONFIG_HOME;
    process.env.XDG_CONFIG_HOME = join(home, "config");
    try {
      rememberEstimate(server.url.origin, estimateId, {
        repository: { url: "https://github.com/acme/example", key: "acme/example" },
        commitSha: commit,
        refName: null,
        baseSha: null,
        baseScanId: null,
        scope: ["src"],
        teamId: null,
        token: undefined,
        account: { company: { id: "account-a", name: "Acme" } },
        guidance,
      } as unknown as ResolvedJob);
    } finally {
      if (previous === undefined) delete process.env.XDG_CONFIG_HOME;
      else process.env.XDG_CONFIG_HOME = previous;
    }
  }

  test("commands printed for a pending estimate name its guidance file, and --estimate alone sends the stored guidance", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    const shown = await result(cli.run(["estimate", "show", estimateId, "--json"]));
    expect(shown.result.scan_command).toContain(" --guidance-file " + file + " ");
    const blocked = await result(cli.run(["estimate", "create", repo, "--scope=lib", "--deep-estimate", "--json"]));
    expect(blocked.result.code).toBe("pending_estimate");
    expect(blocked.result.scan_command).toContain(" --guidance-file " + file + " ");
    writeFileSync(file, "edited after the estimate");
    const started = await result(cli.run(["scan", "start", "--estimate", estimateId, "--json"]));
    expect(started.exit).toBe(0);
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([text]);
  });

  test("the retry of --estimate alone resends the stored guidance, not the file as it is now", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    rmSync(file);
    failScans = 1;
    const first = await result(cli.run(["scan", "start", "--estimate", estimateId, "--json"]));
    expect(first.result.code).toBe("submission_unknown");
    const retry: string = first.result.error.split("Retry with: ")[1];
    expect(retry).toStartWith("secstant scan start --account-id account-a --pin-team --estimate " + estimateId + " --idempotency-key ");
    expect(retry).not.toContain("--guidance-file");
    const recovered = await result(cli.runPrinted(retry));
    expect(recovered.exit).toBe(0);
    expect(recovered.result).toMatchObject({ replayed: true });
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([text, text]);
  });

  test("--estimate alone with --guidance-file sends the file instead of the stored guidance", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    const other = guidanceFile("other.md", "Only the vault is in scope.");
    const started = await result(cli.run(["scan", "start", "--estimate", estimateId, "--guidance-file", other, "--json"]));
    expect(started.exit).toBe(0);
    expect(scanBodies.map((body) => body.options.documentation)).toEqual(["Only the vault is in scope."]);
  });

  test("--estimate alone with a blank --guidance-file sends no guidance, and its retry sends none either", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    const blank = guidanceFile("blank.md", " \n");
    failScans = 1;
    const first = await result(cli.run(["scan", "start", "--estimate", estimateId, "--guidance-file", blank, "--json"]));
    expect(first.result.code).toBe("submission_unknown");
    const retry: string = first.result.error.split("Retry with: ")[1];
    expect(retry).not.toContain("--guidance-file");
    const recovered = await result(cli.runPrinted(retry));
    expect(recovered.exit).toBe(0);
    expect(recovered.result).toMatchObject({ replayed: true });
    expect(scanBodies).toHaveLength(2);
    for (const body of scanBodies) expect(body.options).not.toHaveProperty("documentation");
  });

  test("after a lost scan request, the commands printed for its estimate resend the guidance that request sent", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    const other = guidanceFile("other.md", "Only the vault is in scope.");
    failScans = 1;
    const first = await result(cli.run(["scan", "start", "--estimate", estimateId, "--guidance-file", other, "--json"]));
    expect(first.result.code).toBe("submission_unknown");
    const shown = await result(cli.run(["estimate", "show", estimateId, "--json"]));
    const blocked = await result(cli.run(["estimate", "create", repo, "--scope=lib", "--deep-estimate", "--json"]));
    expect(blocked.result.code).toBe("pending_estimate");
    for (const command of [shown.result.scan_command, blocked.result.scan_command]) {
      expect(command).toStartWith("secstant scan start --account-id account-a --pin-team --estimate " + estimateId + " --idempotency-key ");
      expect(command).not.toContain("--guidance-file");
    }
    writeFileSync(other, "edited after the lost request");
    const recovered = await result(cli.runPrinted(blocked.result.scan_command));
    expect(recovered.exit).toBe(0);
    expect(recovered.result).toMatchObject({ replayed: true });
    expect(scanBodies.map((body) => body.options.documentation)).toEqual(["Only the vault is in scope.", "Only the vault is in scope."]);
  });

  test("after a lost scan request that sent no guidance, the recovery printed for its estimate sends none", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    failScans = 1;
    const first = await result(cli.run(["scan", "start", "--estimate", estimateId, "--guidance-file", guidanceFile("blank.md", " \n"), "--json"]));
    expect(first.result.code).toBe("submission_unknown");
    const blocked = await result(cli.run(["estimate", "create", repo, "--scope=lib", "--deep-estimate", "--json"]));
    expect(blocked.result.code).toBe("pending_estimate");
    expect(blocked.result.scan_command).not.toContain("--guidance-file");
    const recovered = await result(cli.runPrinted(blocked.result.scan_command));
    expect(recovered.exit).toBe(0);
    expect(recovered.result).toMatchObject({ replayed: true });
    expect(scanBodies).toHaveLength(2);
    for (const body of scanBodies) expect(body.options).not.toHaveProperty("documentation");
  });

  test("a scan request the service refuses leaves the estimate's own guidance and file in place", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    refuseScans = 1;
    const refused = await result(cli.run(["scan", "start", "--estimate", estimateId, "--guidance-file", guidanceFile("other.md", "Only the vault is in scope."), "--json"]));
    expect(refused.exit).not.toBe(0);
    expect(refused.result.code).not.toBe("submission_unknown");
    const shown = await result(cli.run(["estimate", "show", estimateId, "--json"]));
    expect(shown.result.scan_command).toContain(" --guidance-file " + file + " ");
    expect(shown.result.scan_command).not.toContain("--idempotency-key");
    const started = await result(cli.run(["scan", "start", "--estimate", estimateId, "--json"]));
    expect(started.exit).toBe(0);
    expect(scanBodies.map((body) => body.options.documentation)).toEqual(["Only the vault is in scope.", text]);
  });

  test("the retry of --estimate alone is refused once the estimate is cancelled and its guidance cleared, instead of sending none", async () => {
    const file = guidanceFile();
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file, "--json"]))).exit).toBe(0);
    failScans = 1;
    const first = await result(cli.run(["scan", "start", "--estimate", estimateId, "--json"]));
    expect(first.result.code).toBe("submission_unknown");
    const retry: string = first.result.error.split("Retry with: ")[1];
    expect((await result(cli.run(["estimate", "cancel", estimateId, "--json"]))).result).toEqual({ estimate_id: estimateId, cancelled: true });
    expect((await result(cli.run(["estimate", "show", estimateId, "--json"]))).result.scan_command).toBeNull();
    const refused = await result(cli.runPrinted(retry));
    expect(refused.exit).toBe(2);
    expect(refused.result.code).toBe("invalid_argument");
    expect(refused.result.error).toBe("estimate eeeeeeee was cancelled on this computer and its stored guidance was cleared, give --guidance-file <path> to send guidance, or an empty file to send none");
    expect(scanBodies).toHaveLength(1);
    const withGuidance = await result(cli.runPrinted(retry + " --guidance-file " + file));
    expect(withGuidance.exit).toBe(0);
    expect(withGuidance.result).toMatchObject({ replayed: true });
    const withNone = await result(cli.runPrinted(retry + " --guidance-file " + guidanceFile("empty.md", "")));
    expect(withNone.exit).toBe(0);
    expect(withNone.result).toMatchObject({ replayed: true });
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([text, text, undefined]);
  });

  test("an estimate made through MCP with guidance gets a printed command that takes it from the estimate, and its retry recovers the scan", async () => {
    rememberMcpEstimate(text);
    const blocked = await result(cli.run(["estimate", "create", repo, "--scope=lib", "--deep-estimate", "--json"]));
    expect(blocked.result.code).toBe("pending_estimate");
    const command: string = blocked.result.scan_command;
    expect(command).toStartWith("secstant scan start --account-id account-a --pin-team --estimate " + estimateId + " --service ");
    failScans = 1;
    const first = await result(cli.runPrinted(command));
    expect(first.result.code).toBe("submission_unknown");
    const retry: string = first.result.error.split("Retry with: ")[1];
    expect(retry).toStartWith("secstant scan start --account-id account-a --pin-team --estimate " + estimateId + " --idempotency-key ");
    expect(retry).toContain(" --recover ");
    const recovered = await result(cli.runPrinted(retry));
    expect(recovered.exit).toBe(0);
    expect(recovered.result).toMatchObject({ replayed: true });
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([text, text]);
    expect(scanBodies[0]).toMatchObject({ scope: { repositories: [{ commit_sha: commit, files: [{ path: "src" }] }] } });
  });

  test("invalid stored guidance names the pending estimate and how to clear it, and estimate cancel clears it", async () => {
    rememberMcpEstimate(text);
    const stored = JSON.parse(readFileSync(jobsFile(), "utf-8"));
    stored[server.url.origin][0].guidance = "secret-marker " + "x".repeat(MAX_GUIDANCE_BYTES);
    writeFileSync(jobsFile(), JSON.stringify(stored));
    const message = `error: the guidance stored with pending estimate eeeeeeee on this computer is not valid, clear the estimate: secstant estimate cancel ${estimateId} --service ${server.url.origin}\n`;
    for (const command of [["scan", "start", "--estimate", estimateId], ["estimate", "create", repo, "--deep-estimate"]]) {
      const refused = await result(cli.run(command));
      expect(refused.exit).toBe(2);
      expect(refused.stderr).toContain(message);
    }
    expect(scanBodies).toEqual([]);
    expect((await result(cli.run(["estimate", "cancel", estimateId, "--json"]))).result).toEqual({ estimate_id: estimateId, cancelled: true });
    expect((await result(cli.run(["estimate", "create", repo, "--deep-estimate", "--json"]))).exit).toBe(0);
  });

  test("the guidance text never reaches the CLI's stderr", async () => {
    const marker = "guidance-marker-7f3c";
    const secret = `The ${marker} role is trusted.\n`;
    const file = guidanceFile("secret.md", secret);
    const stderr: string[] = [];
    stderr.push((await streams(cli.run(["estimate", "create", repo, "--deep-estimate", "--guidance-file", file]))).stderr);
    const json = await result(cli.run(["estimate", "show", estimateId, "--json"]));
    stderr.push(json.stderr, (await streams(cli.run(["estimate", "show", estimateId]))).stderr);
    stderr.push((await streams(cli.run(["estimate", "create", repo, "--scope=lib", "--deep-estimate"]))).stderr);
    failScans = 1;
    const lost = await streams(cli.runPrinted(json.result.scan_command, false));
    stderr.push(lost.stderr);
    const retry = lost.stderr.split("Retry with: ")[1].split("\n")[0];
    const recovered = await streams(cli.runPrinted(retry + " --wait", false));
    expect(recovered.exit).toBe(0);
    stderr.push(recovered.stderr);
    stderr.push((await streams(cli.run(["scan", "start", repo, "--guidance-file", guidanceFile("big.md", marker + "x".repeat(MAX_GUIDANCE_BYTES))]))).stderr);
    stderr.push((await streams(cli.run(["scan", "start", repo, "--guidance-file", guidanceFile("nul.md", marker + "\u0000")]))).stderr);
    expect(scanBodies.map((body) => body.options.documentation)).toEqual([secret, secret]);
    expect(stderr.join("\n")).toContain("Retry with:");
    expect(stderr.join("\n")).not.toContain(marker);
  });

  test("a guidance file far over the limit, or one that is not a regular file, is refused without reading it whole", async () => {
    const large = guidanceFile("large.md", "x".repeat(20000));
    const pipe = join(home, "pipe.md");
    expect(Bun.spawnSync(["mkfifo", pipe]).exitCode).toBe(0);
    const cases: [string, string][] = [
      [large, "the guidance file " + large + " is 20000 bytes and at most 16384 are accepted, shorten it"],
      ["/dev/zero", "cannot read the guidance file /dev/zero: it is not a regular file"],
      ["/dev/null", "cannot read the guidance file /dev/null: it is not a regular file"],
      [pipe, "cannot read the guidance file " + pipe + ": it is not a regular file"],
    ];
    for (const command of [["estimate", "create", repo, "--deep-estimate"], ["scan", "start", repo]]) {
      for (const [file, message] of cases) {
        const refused = await result(cli.run([...command, "--guidance-file", file]));
        expect(refused.exit).toBe(2);
        expect(refused.stderr).toContain("error: " + message + "\n");
      }
      const redirected = await streams(cli.runPrinted(["secstant", ...command, "--guidance-file", "/dev/stdin"].join(" ") + " < " + guidanceFile(), false));
      expect(redirected.exit).toBe(2);
      expect(redirected.stderr).toContain("error: cannot read the guidance file /dev/stdin: it is not a regular file\n");
    }
    expect(requests).toBe(0);
  });

  test("an unreadable or invalid guidance file stops estimate create and scan start before any request", async () => {
    const cases: [string, string][] = [
      [join(home, "missing.md"), "cannot read the guidance file " + join(home, "missing.md") + ": it does not exist"],
      [home, "cannot read the guidance file " + home + ": it is a directory"],
      [guidanceFile("latin1.md", new Uint8Array([0x41, 0xe9, 0x0a])), "cannot read the guidance file " + join(home, "latin1.md") + ": it is not UTF-8 text"],
      [guidanceFile("long.md", "x".repeat(16385)), "the guidance file " + join(home, "long.md") + " is 16385 bytes and at most 16384 are accepted, shorten it"],
      [guidanceFile("nul.md", "a\u0000b"), "the guidance file " + join(home, "nul.md") + " contains a NUL character, remove it"],
    ];
    for (const command of [["estimate", "create", repo, "--deep-estimate"], ["scan", "start", repo]]) {
      for (const [file, message] of cases) {
        const refused = await result(cli.run([...command, "--guidance-file", file]));
        expect(refused.exit).toBe(2);
        expect(refused.stderr).toContain("error: " + message + "\n");
      }
    }
    expect(requests).toBe(0);
  });
});
