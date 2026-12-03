import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HttpTransport, SecstantApiError } from "../src/kernel/http";
import { ToolError } from "../src/kernel/errors";
import { ServiceClient, type AccountResponse } from "../src/service/api";
import { submitScan, waitForEstimate, waitForScan, type ResolvedJob } from "../src/service/jobs";

const SERVICE = "https://scan.example.com";
const SCAN_ID = "scan_11111111-2222-3333-4444-555555555555";

type Reply = () => Response;

function json(status: number, body: unknown): Reply {
  return () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const running = json(200, { id: SCAN_ID, status: "running" });
const completed = json(200, { id: SCAN_ID, status: "completed", findings: [] });
const internalError = json(500, { error: { code: "internal_error", message: "An internal error occurred while processing the request" } });
const gatewayTimeout: Reply = () => new Response("<html>504</html>", { status: 504, headers: { "Content-Type": "text/html" } });
const unreachable: Reply = () => {
  throw new Error("socket closed");
};

function service(replies: Reply[]): ServiceClient {
  const fetchImplementation = (async () => replies.shift()!()) as unknown as typeof fetch;
  return new ServiceClient(new HttpTransport({ baseUrl: SERVICE, fetchImplementation, retryBudgetMs: 0 }));
}

describe("waiting for a scan", () => {
  test("status reads that fail for a while do not end the wait", async () => {
    const client = service([running, internalError, unreachable, gatewayTimeout, running, internalError, completed]);
    const outages: unknown[] = [];
    const scan = await waitForScan(client, SCAN_ID, { pollMs: 1, onOutage: (error) => outages.push(error) });
    expect(scan.status).toBe("completed");
    expect(outages).toHaveLength(2);
  });
});

for (const [kind, wait] of [["scan", waitForScan], ["estimate", waitForEstimate]] as const) {
  test(`${kind} wait recovers from a 429, an empty 200, and a non-JSON 200 using only status reads`, async () => {
    const replies = [json(429, {}), () => new Response(""), () => new Response("<html>"), completed];
    const requests: string[] = [];
    const client = new ServiceClient(new HttpTransport({
      baseUrl: SERVICE,
      retryBudgetMs: 0,
      fetchImplementation: (async (url, init) => {
        requests.push(`${init?.method} ${new URL(String(url)).pathname}`);
        return replies.shift()!();
      }) as typeof fetch,
    }));
    expect((await wait(client, SCAN_ID, { pollMs: 1 })).status).toBe("completed");
    expect(requests).toEqual(Array(4).fill(`GET /portal/v1/company/${kind}s/${SCAN_ID}`));
  });

  test(`${kind} wait retries missing and unknown statuses within one outage`, async () => {
    const outages: unknown[] = [];
    const replies = [json(200, {}), json(200, { status: "unrecognized" }), completed];
    expect((await wait(service(replies), SCAN_ID, { pollMs: 1, onOutage: error => outages.push(error) })).status).toBe("completed");
    expect(outages).toHaveLength(1);
    expect(replies).toHaveLength(0);
  });

  test(`${kind} wait stops on terminal status errors and a Retry-After beyond the outage budget`, async () => {
    for (const status of [403, 404, 429]) {
      const reply = () => new Response("{}", { status, headers: { "Retry-After": "3600" } });
      const replies = [reply, completed];
      const outages: unknown[] = [];
      await expect(wait(service(replies), SCAN_ID, { pollMs: 1, onOutage: (error) => outages.push(error) })).rejects.toMatchObject({ status });
      expect(outages).toEqual([]);
      expect(replies).toHaveLength(1);
    }
  });
}

test("cancelling during Retry-After stops the wait before the next status request", async () => {
  const replies = [() => new Response("{}", { status: 429, headers: { "Retry-After": "60" } }), completed];
  await expect(waitForScan(service(replies), SCAN_ID, { pollMs: 1, signal: AbortSignal.timeout(50) })).rejects.toThrow();
  expect(replies).toHaveLength(1);
});

describe("submitting a scan", () => {
  let configHome: string;
  let previousHome: string | undefined;

  beforeEach(() => {
    previousHome = process.env.XDG_CONFIG_HOME;
    configHome = mkdtempSync(join(tmpdir(), "secstant-submit-"));
    process.env.XDG_CONFIG_HOME = configHome;
  });
  afterEach(() => {
    if (previousHome === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previousHome;
    rmSync(configHome, { recursive: true, force: true });
  });

  const job: ResolvedJob = {
    repository: { owner: "acme", name: "vault", url: "https://github.com/acme/vault", key: "acme/vault" },
    commitSha: "a".repeat(40),
    refName: "main",
    baseSha: null,
    baseScanId: null,
    scope: [],
    teamId: null,
    token: undefined,
    account: {} as AccountResponse,
  };

  test("a server error that carries an error code still tells how to retry with the same key", async () => {
    const client = service([internalError]);
    const failure = await submitScan(client, job, undefined, "key-1", "rerun with --idempotency-key key-1").catch((error) => error);
    expect(failure).toBeInstanceOf(ToolError);
    expect(failure.code).toBe("submission_unknown");
    expect(failure.message).toContain("internal_error");
    expect(failure.message).toContain("rerun with --idempotency-key key-1");
  });
});

test("the public HTTP error accepts a relative Retry-After and records its deadline", () => {
  const start = Date.now();
  const error = new SecstantApiError({ status: 429, code: null, message: "busy", body: null, method: "GET", path: "/", retryAfterSeconds: 10 });
  expect(error.retryAt).toBeGreaterThanOrEqual(start + 10_000);
  expect(error.retryAt).toBeLessThanOrEqual(Date.now() + 10_000);
  expect(error.retryAfterSeconds).toBe(10);
});
