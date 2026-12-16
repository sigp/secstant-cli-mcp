import { afterEach, beforeEach, expect, spyOn, test, type Mock } from "bun:test";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { CommandInput } from "../src/kernel/framework";
import { HttpTransport } from "../src/kernel/http";
import { ServiceClient } from "../src/service/api";
import { registerServiceTools, ServiceSession } from "../src/service/mcp";

const peer = { name: "wait-test", version: "1" };
const fullId = "scan:scan_12345678-1111-2222-3333-444444444444";
const prefix = "scan:12345678";
let respond: (req: IncomingMessage, res: ServerResponse) => void;
let http: ReturnType<typeof createServer>;
let client: Client;
let server: McpServer;
let clock: Mock<typeof Date.now>;

beforeEach(async () => {
  const started = Date.now() - performance.now();
  clock = spyOn(Date, "now").mockImplementation(() => Math.floor(started + performance.now()));
  http = createServer((req, res) => respond(req, res));
  await new Promise<void>(resolve => http.listen(0, "127.0.0.1", resolve));
  const address = http.address();
  if (!address || typeof address === "string") throw new Error("Expected TCP fixture address");
  const service = new ServiceClient(new HttpTransport({ baseUrl: "http://127.0.0.1:" + address.port, retryBudgetMs: 0 }));
  const session = new ServiceSession(new CommandInput([], {}));
  const context = session.context();
  context.service = async () => service;
  session.context = () => context;
  server = new McpServer(peer);
  registerServiceTools(server, session);
  client = new Client(peer);
  const [local, remote] = InMemoryTransport.createLinkedPair();
  await server.connect(remote);
  await client.connect(local);
});

afterEach(async () => {
  clock.mockRestore();
  http.closeAllConnections();
  await Promise.all([new Promise<void>(resolve => http.close(() => resolve())), client.close(), server.close()]);
});

async function wait(waitId: string, seconds: number, signal?: AbortSignal) {
  const reply = CallToolResultSchema.parse(await client.callTool({
    name: "secstant_wait", arguments: { wait_id: waitId, timeout_seconds: seconds },
  }, undefined, { signal }));
  const [item] = reply.content;
  if (item.type !== "text") throw new Error("Expected text result");
  return { isError: reply.isError === true, body: JSON.parse(item.text) };
}

test("HTTP 403 stays a denial when its body stalls past the MCP wait deadline", async () => {
  respond = (_req, res) => {
    res.writeHead(403, { "Content-Type": "application/json" });
    res.write("{");
  };
  const result = await wait(fullId, 1);
  expect(result).toMatchObject({ isError: true, body: { status: 403 } });
});

for (const waitId of [fullId, prefix]) {
  test("a stalled 429 reports Retry-After from header receipt for " + waitId, async () => {
    const requests: string[] = [];
    respond = (req, res) => {
      requests.push(req.url!);
      res.writeHead(429, { "Retry-After": "3600", "Content-Type": "application/json" });
      res.write("{");
    };
    const { body, isError } = await wait(waitId, 2);
    expect(requests).toHaveLength(1);
    if (waitId === prefix) {
      expect(isError).toBe(true);
      expect(body).toMatchObject({ status: 429, reference: "12345678" });
      expect(body.wait_id).toBeUndefined();
    } else {
      expect(isError).toBe(false);
      expect(body).toMatchObject({ status: "running", wait_id: fullId });
    }
    expect(body.retry_after_seconds).toBeLessThanOrEqual(3599);
    expect(body.retry_after_seconds).toBeGreaterThanOrEqual(3597);
  });
}

test("a rate-limited short-ID lookup carries the parsed service error and delay", async () => {
  respond = (_req, res) => {
    res.writeHead(429, { "Retry-After": "3600", "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: { code: "rate_limit_exceeded", message: "Slow down" } }));
  };
  const { isError, body } = await wait(prefix, 5);
  expect(isError).toBe(true);
  expect(body).toMatchObject({ status: 429, code: "rate_limit_exceeded", retry_after_seconds: 3600 });
});

test("explicit cancellation closes a stalled error response", async () => {
  const started = Promise.withResolvers<void>();
  const closed = Promise.withResolvers<void>();
  respond = (req, res) => {
    req.socket.once("close", () => closed.resolve());
    res.writeHead(429, { "Retry-After": "3600" });
    res.write("{");
    started.resolve();
  };
  const controller = new AbortController();
  const waiting = wait(fullId, 5, controller.signal);
  await started.promise;
  controller.abort(new Error("stop waiting"));
  await expect(waiting).rejects.toThrow("stop waiting");
  await closed.promise;
});

test("a stalled temporary HTTP 503 still returns a resumable full handle at the deadline", async () => {
  respond = (_req, res) => {
    res.writeHead(503, { "Content-Type": "application/json" });
    res.write("{");
  };
  const result = await wait(fullId, 1);
  expect(result).toMatchObject({ isError: false, body: { status: "running", wait_id: fullId } });
});

test("date-form Retry-After on a stalled 429 counts down to the date in the header", async () => {
  let retryAt = 0;
  respond = (_req, res) => {
    retryAt = Math.floor(Date.now() / 1000) * 1000 + 3_600_000;
    res.writeHead(429, { "Retry-After": new Date(retryAt).toUTCString() });
    res.write("{");
  };
  const { body } = await wait(fullId, 2);
  const remaining = Math.ceil((retryAt - Date.now()) / 1000);
  expect(body).toMatchObject({ status: "running", wait_id: fullId });
  expect(body.retry_after_seconds).toBeGreaterThanOrEqual(remaining);
  expect(body.retry_after_seconds).toBeLessThanOrEqual(remaining + 1);
  expect(body.retry_after_seconds).toBeLessThan(3600);
});
