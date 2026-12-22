import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { LOCK_HOLDER_KEYCHAIN_CALLS, keychainTiming, lockTiming } from "../src/service/credentials";

const ENTRY = resolve(import.meta.dir, "../src/index.ts");
const STUB = resolve(import.meta.dir, "fixtures/keychain-stub.ts");
const CHILD = resolve(import.meta.dir, "fixtures/keychain-child.ts");
const NOTICE = "Waiting for the macOS keychain. If a keychain prompt is open, enter your login password and choose Always Allow.";
const LINUX_NOTICE =
  "Waiting for the system keyring. If a keyring prompt is open, unlock the keyring. On a machine with no desktop session, set SECSTANT_CREDENTIALS_STORE=file and then run: secstant login";
const WINDOWS_NOTICE = "Waiting for the Windows credential store. If a Windows prompt is open, answer it.";
const READ_FAILED = "reading the sign-in from the OS keychain failed: ";
const BUSY = "an earlier request to the OS keychain is still waiting, answer the open prompt and try again, or in an MCP server, restart the server";
const LOCK_NOTICE = "Waiting for another secstant command to finish.";
const EXPIRED = "did not answer within 1 seconds, try again";
const root = mkdtempSync(join(tmpdir(), "secstant-keychain-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const ACCESS = `${encode({ alg: "RS256" })}.${encode({ sub: "user_1", sid: "session_1", exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;

type Answer = number | null | "reject";

interface Stub {
  platform?: string;
  promptMs?: number;
  noticeMs?: number;
  answers?: Record<string, Answer[]>;
}

const PROBE = "get availability-check";
const ACCESS_READ = "get access-token";
const REFRESH_READ = "get refresh-token";
const slowReads = (answer: Answer) => ({ [ACCESS_READ]: [answer], [REFRESH_READ]: [answer] });
const occurrences = (text: string, part: string) => text.split(part).length - 1;

function setup(stub: Stub = {}, tokens: "keychain" | "file" = "keychain", account = "Acme") {
  const seen: string[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const url = new URL(request.url);
      seen.push(request.headers.get("Authorization") ?? "");
      if (url.pathname === "/portal/v1/company") {
        return Response.json({
          user: {},
          company: { id: "account-a", workosOrganisationId: "org_1", name: account, portalUrl: "", billingUrl: "", accountRole: "member", permissions: [], scanEstimateCostLimitUsd: null, credits: null },
        });
      }
      if (url.pathname === "/user_management/authorize/device") {
        return Response.json({ device_code: "device-1", user_code: "ABCD", verification_uri: `${url.origin}/device`, expires_in: 60, interval: 0.05 });
      }
      if (url.pathname === "/user_management/authenticate") return Response.json({ access_token: ACCESS, refresh_token: "refresh-2", organization_id: "org_1", user: { id: "user_1" } });
      if (url.pathname === "/portal/v1/company/units") return Response.json({ units: [] });
      return Response.json({ error: { code: "not_found", message: "Not found" } }, { status: 404 });
    },
  });
  const service = server.url.origin;
  const home = mkdtempSync(join(root, "home-"));
  mkdirSync(join(home, "secstant"));
  const entry = {
    clientId: "client_1",
    apiUrl: "https://api.workos.invalid",
    organizationId: "org_1",
    user: { id: "user_1", email: "person@example.com", name: null },
    ...(tokens === "keychain" ? { tokens } : { tokens, accessToken: ACCESS, refreshToken: "refresh-1" }),
  };
  writeFileSync(join(home, "secstant", "credentials.json"), JSON.stringify({ version: 2, service, servers: { [service]: entry } }));
  const log = join(home, "keychain.log");
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? "",
    XDG_CONFIG_HOME: home,
    SECSTANT_GH_LOGIN: "off",
    SECSTANT_SERVICE: service,
    SECSTANT_TEST_KEYCHAIN: JSON.stringify({ platform: "darwin", promptMs: 5_000, noticeMs: 1_000, answers: {}, ...stub, log, tokens: { "access-token": ACCESS, "refresh-token": "refresh-1" } }),
  };
  const calls = () => (existsSync(log) ? readFileSync(log, "utf-8").trim().split("\n") : []);
  const started = () => calls().filter((line) => line.startsWith("start ")).map((line) => line.slice("start ".length));
  return { env, seen, calls, started, stop: () => server.stop(true) };
}

async function finished(child: Bun.Subprocess<"ignore", "pipe", "pipe">) {
  const since = Date.now();
  const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  return { stdout, stderr, code, seconds: (Date.now() - since) / 1000 };
}

function spawnBun(args: string[], env: Record<string, string>) {
  return Bun.spawn([process.execPath, "--no-env-file", "--preload", STUB, ...args], { env, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: 20_000, killSignal: "SIGKILL" });
}

async function whoami(stub: Stub) {
  const fixture = setup(stub);
  try {
    return { ...(await finished(spawnBun([ENTRY, "whoami", "--json"], fixture.env))), seen: fixture.seen, started: fixture.started() };
  } finally {
    await fixture.stop();
  }
}

async function child(scenario: string[], stub: Stub, tokens?: "keychain" | "file") {
  const fixture = setup(stub, tokens);
  try {
    const result = await finished(spawnBun([CHILD, ...scenario], fixture.env));
    expect(result.stderr.replaceAll(NOTICE, "").trim()).toBe("");
    return { ...result, value: JSON.parse(result.stdout), calls: fixture.calls(), started: fixture.started() };
  } finally {
    await fixture.stop();
  }
}

function lines(text: string): Record<string, unknown>[] {
  return text.trim().split("\n").map((line) => JSON.parse(line));
}

async function untilTrue(check: () => boolean) {
  const limit = Date.now() + 10_000;
  while (!check()) {
    if (Date.now() > limit) throw new Error("the condition did not become true in 10 seconds");
    await Bun.sleep(10);
  }
}

async function mcp(stub: Stub) {
  const fixture = setup(stub);
  const transport = new StdioClientTransport({ command: process.execPath, args: ["--no-env-file", "--preload", STUB, ENTRY, "mcp"], env: fixture.env, stderr: "pipe" });
  let stderr = "";
  transport.stderr?.on("data", (chunk) => (stderr += String(chunk)));
  const client = new Client({ name: "test", version: "1" });
  await client.connect(transport);
  return {
    ...fixture,
    account: () => client.callTool({ name: "secstant_account", arguments: {} }),
    stderr: () => stderr,
    stop: async () => {
      await client.close();
      await fixture.stop();
    },
  };
}

function mostOpen(calls: string[]): number {
  let open = 0;
  let most = 0;
  for (const line of calls) {
    open += line.startsWith("start ") ? 1 : -1;
    most = Math.max(most, open);
  }
  return most;
}

describe("keychain prompt", () => {
  test("every keychain call waits 90 seconds for a person, with the notice after 2 seconds", () => {
    expect(keychainTiming).toEqual({ promptMs: 90_000, noticeMs: 2_000, platform: process.platform });
  });

  test("a keychain read that a person answers after the notice delay succeeds, and the notice goes to stderr only", async () => {
    const result = await whoami({ noticeMs: 100, answers: slowReads(600) });
    expect(result.code).toBe(0);
    expect(result.seen).toContain(`Bearer ${ACCESS}`);
    expect(JSON.parse(result.stdout)).toMatchObject({ account: { name: "Acme" } });
    expect(result.stdout).not.toContain("keychain");
    expect(occurrences(result.stderr, NOTICE)).toBe(1);
  });

  test("a keychain read that answers before the notice delay prints no notice", async () => {
    const result = await whoami({});
    expect(result.code).toBe(0);
    expect(result.stderr).not.toContain("Waiting");
  });

  test("a Linux keyring read that answers after the old 5 second bound succeeds, with the Linux notice", async () => {
    const result = await whoami({ platform: "linux", promptMs: 20_000, noticeMs: 100, answers: { [ACCESS_READ]: [5_500, 0] } });
    expect(result.code).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({ account: { name: "Acme" } });
    expect(occurrences(result.stderr, LINUX_NOTICE)).toBe(1);
  }, 25_000);

  test("an availability probe that answers after the old 5 second bound keeps the keychain in use", async () => {
    const result = await whoami({ platform: "linux", promptMs: 20_000, noticeMs: 100, answers: { [PROBE]: [5_500] } });
    expect(result.code).toBe(0);
    expect(result.seen).toContain(`Bearer ${ACCESS}`);
  }, 25_000);

  test("Windows gets its own notice", async () => {
    const result = await whoami({ platform: "win32", noticeMs: 100, answers: slowReads(600) });
    expect(result.code).toBe(0);
    expect(occurrences(result.stderr, WINDOWS_NOTICE)).toBe(1);
    expect(result.stdout).not.toContain("Waiting");
  });

  const expiries = {
    darwin: `the macOS keychain ${EXPIRED}, and if a keychain prompt is open, enter your login password and choose Always Allow`,
    linux: `the system keyring ${EXPIRED}, and if a keyring prompt is open, unlock the keyring, or on a machine with no desktop session, set SECSTANT_CREDENTIALS_STORE=file and then run: secstant login`,
    win32: `the Windows credential store ${EXPIRED}, and if a Windows prompt is open, answer it`,
  };
  for (const [platform, message] of Object.entries(expiries)) {
    for (const [item, answers] of [["token read", slowReads(null)], ["probe", { [PROBE]: [null] }]] as const) {
      test(`an unanswered ${item} on ${platform} fails after the bound, says what to do and exits`, async () => {
        const result = await whoami({ platform, promptMs: 1_000, noticeMs: 100, answers });
        expect(result.code).toBe(1);
        expect(result.stderr.trim().split("\n").at(-1)).toBe(`error: ${READ_FAILED}${message}`);
        expect(JSON.parse(result.stdout)).toMatchObject({ error: `${READ_FAILED}${message}`, code: "keychain_unavailable" });
        expect(result.seconds).toBeLessThan(5);
      });
    }
  }

  test("the file store route of the Linux hint works for a sign-in that is in a keyring that never answers", async () => {
    const fixture = setup({ platform: "linux", answers: { [PROBE]: [null], ...slowReads(null) } });
    const env = { ...fixture.env, SECSTANT_CREDENTIALS_STORE: "file", SECSTANT_NO_BROWSER: "1", SECSTANT_WORKOS_API_URL: fixture.env.SECSTANT_SERVICE };
    try {
      for (const command of ["login", "whoami"]) {
        const result = await finished(spawnBun([ENTRY, command, "--json"], env));
        expect(result.stderr).not.toContain("error:");
        expect(result.code).toBe(0);
      }
      expect(fixture.started()).toEqual([]);
    } finally {
      await fixture.stop();
    }
  });

  test("a keychain that refuses the probe is reported with its reason", async () => {
    const result = await whoami({ answers: { [PROBE]: ["reject"] } });
    expect(result.stderr).toContain("error: the sign-in is kept in the OS keychain, which cannot be used here (the keychain refused), run: secstant login");
  });

  test("a refused read ends the command at once, opens no second dialog and prints no notice", async () => {
    const result = await whoami({ promptMs: 6_000, noticeMs: 100, answers: { [ACCESS_READ]: ["reject"], [REFRESH_READ]: [null] } });
    expect(result.code).toBe(1);
    expect(result.stderr.trim().split("\n").at(-1)).toBe(`error: ${READ_FAILED}the keychain refused`);
    expect(result.stderr).not.toContain("Waiting");
    expect(result.started).toEqual([PROBE, ACCESS_READ]);
    expect(result.seconds).toBeLessThan(4);
  });

  for (const [streams, redirect] of [["stdout", "2>/dev/null"], ["stdout and stderr on one pipe", "2>&1"]]) {
    test(`a late reader of ${streams} gets every byte before the process exits`, async () => {
      const fixture = setup({}, "keychain", "x".repeat(600_000));
      const run = (script: string) => finished(Bun.spawn(["/bin/sh", "-c", script, process.execPath, "--no-env-file", "--preload", STUB, ENTRY, "whoami", "--json"], { env: fixture.env, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: 20_000, killSignal: "SIGKILL" }));
      const file = join(fixture.env.XDG_CONFIG_HOME, "output");
      try {
        await run(`"$0" "$@" >"${file}" ${redirect}`);
        const expected = readFileSync(file, "utf-8");
        expect(expected.length).toBeGreaterThan(600_000);
        const late = await run(`"$0" "$@" ${redirect} | (sleep 1; cat)`);
        expect(late.stdout.length).toBe(expected.length);
        expect(late.stdout === expected).toBe(true);
      } finally {
        await fixture.stop();
      }
    });
  }
});

describe("keychain calls", () => {
  test("concurrent reads share one call for each item, and the calls run one at a time", async () => {
    const result = await child(["concurrent"], { answers: slowReads(100) });
    expect(result.value).toEqual(["ok", "ok", "ok"]);
    expect(result.started).toEqual([PROBE, ACCESS_READ, REFRESH_READ]);
    expect(mostOpen(result.calls)).toBe(1);
  });

  test("a read asked for after a write does not share the read from before it", async () => {
    const result = await child(["rewrite"], { answers: { "set refresh-token": [300], [ACCESS_READ]: [600, 0] } });
    expect(result.value).toEqual(["ok", "ok", "ok"]);
    expect(mostOpen(result.calls)).toBe(1);
    expect(result.started.filter((call) => call.endsWith("access-token"))).toEqual([ACCESS_READ, "set access-token", ACCESS_READ]);
  });

  for (const [item, call, value] of [["read", ACCESS_READ, [PROBE, ACCESS_READ, ACCESS_READ, REFRESH_READ]], ["probe", PROBE, [PROBE, PROBE, ACCESS_READ, REFRESH_READ]]] as const) {
    test(`behind an expired ${item} the next call fails at once, and the keychain is used again after the late answer`, async () => {
      const result = await child(["repeat", "1200"], { promptMs: 1_000, noticeMs: 5_000, answers: { [call]: [1_700, 0] } });
      expect(result.value).toEqual({ first: expect.stringContaining(EXPIRED), second: `${READ_FAILED}${BUSY}`, waited: expect.any(Number), third: "ok" });
      expect(result.value.waited).toBeLessThan(500);
      expect(result.started).toEqual([...value]);
    });
  }

  test("a probe with a definite answer is remembered", async () => {
    const refused = await child(["repeat", "0"], { answers: { [PROBE]: ["reject"] } });
    expect(refused.started).toEqual([PROBE]);
    const available = await child(["repeat", "0"], {});
    expect(available.started.filter((call) => call === PROBE)).toHaveLength(1);
  });

  test("a read asked for after a delete does not share the read from before it", async () => {
    const result = await child(["replaced"], { answers: { [ACCESS_READ]: [400, 0] } });
    expect(result.value).toEqual(["ok", "ok", true]);
    expect(result.started.filter((call) => call.endsWith("access-token"))).toEqual([ACCESS_READ, "delete access-token", ACCESS_READ]);
  });

  test("an unanswered write costs one bound, its cleanup never starts later, and the next write uses the keychain", async () => {
    const result = await child(["write", "1200"], { promptMs: 1_000, noticeMs: 5_000, answers: { "set refresh-token": [1_700, 0] } });
    expect(result.value).toEqual([{ tokens: "file", waited: expect.any(Number) }, "keychain"]);
    expect(result.value[0].waited).toBeLessThan(1_800);
    expect(result.started).toEqual([PROBE, "set refresh-token", "set refresh-token", "set access-token"]);
  });

  test("a write whose probe is never answered keeps the sign-in in the file", async () => {
    const result = await child(["write", "0"], { promptMs: 500, noticeMs: 5_000, answers: { [PROBE]: [null] } });
    expect(result.value).toEqual([{ tokens: "file", waited: expect.any(Number) }, "file"]);
    expect(result.started).toEqual([PROBE]);
  });

  test("an unanswered keychain delete expires and is reported", async () => {
    const result = await child(["remove"], { promptMs: 300, noticeMs: 5_000, answers: { "delete access-token": [null] } });
    expect(result.value).toBe(false);
    expect(result.seconds).toBeLessThan(5);
  });
});

describe("keychain notice in an MCP server", () => {
  test("the notice prints once for each tool call, after the one at the start", async () => {
    const server = await mcp({ noticeMs: 100, answers: slowReads(300) });
    try {
      await untilTrue(() => server.seen.length === 1);
      expect(occurrences(server.stderr(), NOTICE)).toBe(1);
      for (const expected of [2, 3]) {
        expect((await server.account()).isError).toBeFalsy();
        await untilTrue(() => occurrences(server.stderr(), NOTICE) >= expected);
        expect(occurrences(server.stderr(), NOTICE)).toBe(expected);
      }
    } finally {
      await server.stop();
    }
  }, 20_000);

  test("a keychain that answers before the notice delay leaves no notice behind", async () => {
    const server = await mcp({ noticeMs: 500 });
    try {
      expect((await server.account()).isError).toBeFalsy();
      await Bun.sleep(900);
      expect(server.stderr()).not.toContain("Waiting");
    } finally {
      await server.stop();
    }
  });

  test("a tool call during the check at the start opens one dialog at a time", async () => {
    const server = await mcp({ noticeMs: 100, answers: slowReads(300) });
    try {
      expect((await server.account()).isError).toBeFalsy();
      expect(server.started().slice(0, 3)).toEqual([PROBE, ACCESS_READ, REFRESH_READ]);
      expect(mostOpen(server.calls())).toBe(1);
    } finally {
      await server.stop();
    }
  }, 20_000);
});

describe("an MCP server behind an unanswered keychain call", () => {
  test("three tool calls fail at once, and a tool call after the late answer succeeds", async () => {
    const server = await mcp({ promptMs: 1_000, answers: { [ACCESS_READ]: [3_000, 0] } });
    try {
      await untilTrue(() => server.started().includes(ACCESS_READ));
      await Bun.sleep(1_300);
      const since = Date.now();
      const results = await Promise.all([server.account(), server.account(), server.account()]);
      expect(Date.now() - since).toBeLessThan(700);
      for (const result of results) expect(result).toMatchObject({ isError: true, content: [{ text: expect.stringContaining(BUSY) }] });
      expect(server.started()).toEqual([PROBE, ACCESS_READ]);
      await untilTrue(() => server.calls().includes(`end ${ACCESS_READ}`));
      expect((await server.account()).isError).toBeFalsy();
    } finally {
      await server.stop();
    }
  }, 20_000);
});

describe("credentials lock", () => {
  async function contend(holdMs: number, timing: Partial<typeof lockTiming>, stub: Stub = {}) {
    const fixture = setup(stub);
    const env = { ...fixture.env, SECSTANT_TEST_LOCK: JSON.stringify(timing) };
    try {
      const holder = finished(spawnBun([CHILD, "hold", String(holdMs)], env));
      await untilTrue(() => existsSync(join(env.XDG_CONFIG_HOME, "secstant", "credentials.json.lock")));
      const waiter = finished(spawnBun([CHILD, "wait"], env));
      const [held, waited] = await Promise.all([holder, waiter]);
      expect([held.code, waited.code]).toEqual([0, 0]);
      return { held: lines(held.stdout), waited: lines(waited.stdout), stderr: [held.stderr, waited.stderr] };
    } finally {
      await fixture.stop();
    }
  }

  test("a holder longer than the stale limit keeps the lock, and its heartbeat ends with it", async () => {
    const { held, waited } = await contend(2_500, { staleMs: 800, heartbeatMs: 100, waitMs: 15_000 });
    expect(waited).toHaveLength(2);
    expect(Number(waited[0].entered)).toBeGreaterThanOrEqual(Number(held[1].released));
    expect(held[0].heartbeats).toBe(1);
    expect(held[2].heartbeats).toBe(0);
  }, 20_000);

  test("a waiter gives up at the wait limit", async () => {
    const { waited } = await contend(3_000, { waitMs: 500 });
    expect(waited).toEqual([{ result: expect.stringContaining("stayed locked"), waited: expect.any(Number) }]);
    expect(Number(waited[0].waited)).toBeGreaterThanOrEqual(500);
    expect(Number(waited[0].waited)).toBeLessThan(2_500);
  }, 20_000);

  test("a waiter says once on stderr that it waits, and a later keychain wait has its own notice", async () => {
    const { waited, stderr } = await contend(1_500, {}, { noticeMs: 200, answers: slowReads(500) });
    expect(waited.at(-1)).toMatchObject({ result: "ok" });
    expect(stderr).toEqual(["", `${LOCK_NOTICE}\n${NOTICE}\n`]);
  }, 20_000);

  test("a waiter that gets the lock before the notice delay prints nothing", async () => {
    const { stderr } = await contend(500, {}, { noticeMs: 5_000 });
    expect(stderr).toEqual(["", ""]);
  }, 20_000);

  test("a waiter takes over the lock of a process that died", async () => {
    const fixture = setup();
    const lock = join(fixture.env.XDG_CONFIG_HOME, "secstant", "credentials.json.lock");
    const env = { ...fixture.env, SECSTANT_TEST_LOCK: JSON.stringify({ staleMs: 1_000, heartbeatMs: 100, waitMs: 6_000 }) };
    try {
      const holder = spawnBun([CHILD, "hold", "15000"], env);
      await untilTrue(() => existsSync(lock));
      holder.kill("SIGKILL");
      await holder.exited;
      expect(existsSync(lock)).toBe(true);
      const waiter = await finished(spawnBun([CHILD, "wait"], env));
      expect(lines(waiter.stdout).at(-1)).toMatchObject({ result: "ok" });
      expect(existsSync(lock)).toBe(false);
    } finally {
      await fixture.stop();
    }
  }, 20_000);

  test("the wait limit outlasts a holder whose every keychain call is answered at the last moment", () => {
    expect(lockTiming).toEqual({ staleMs: 60_000, heartbeatMs: 15_000, waitMs: 1_080_000 });
    expect(lockTiming.waitMs).toBeGreaterThan(LOCK_HOLDER_KEYCHAIN_CALLS * keychainTiming.promptMs + 30_000);
  });

  test("the longest refresh makes the number of keychain calls that the wait limit counts", async () => {
    const result = await child(["renew", ACCESS], { answers: { "set access-token": [0, 0, "reject"] } });
    expect(result.value).toEqual([true, 2, "file"]);
    expect(result.started).toHaveLength(LOCK_HOLDER_KEYCHAIN_CALLS);
  });
});
