import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ENTRY = resolve(import.meta.dir, "../src/index.ts");
const STUB = resolve(import.meta.dir, "fixtures/keychain-stub.ts");
const NOTICE = "Waiting for the macOS keychain. Enter your login password and choose Always Allow.";
const root = mkdtempSync(join(tmpdir(), "secstant-keychain-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const ACCESS = `${encode({ alg: "RS256" })}.${encode({ sub: "user_1", sid: "session_1", exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;

interface Stub {
  prompts: boolean;
  quickMs: number;
  promptMs: number;
  noticeMs: number;
  probeMs: number | null;
  getMs: number | null;
}

async function whoami(stub: Stub) {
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
          company: { id: "account-a", workosOrganisationId: "org_1", name: "Acme", portalUrl: "", billingUrl: "", accountRole: "member", permissions: [], scanEstimateCostLimitUsd: null, credits: null },
        });
      }
      if (url.pathname === "/portal/v1/company/units") return Response.json({ units: [] });
      return Response.json({ error: { code: "not_found", message: "Not found" } }, { status: 404 });
    },
  });
  const home = mkdtempSync(join(root, "home-"));
  mkdirSync(join(home, "secstant"));
  const entry = { clientId: "client_1", apiUrl: "https://api.workos.invalid", organizationId: "org_1", user: { id: "user_1", email: "person@example.com", name: null }, tokens: "keychain" };
  writeFileSync(join(home, "secstant", "credentials.json"), JSON.stringify({ version: 2, service: server.url.origin, servers: { [server.url.origin]: entry } }));
  const started = Date.now();
  try {
    const child = Bun.spawn([process.execPath, "--no-env-file", "--preload", STUB, ENTRY, "whoami", "--json"], {
      env: {
        PATH: process.env.PATH ?? "",
        XDG_CONFIG_HOME: home,
        SECSTANT_GH_LOGIN: "off",
        SECSTANT_TEST_KEYCHAIN: JSON.stringify({ ...stub, tokens: { "access-token": ACCESS, "refresh-token": "refresh-1" } }),
      },
      stdout: "pipe",
      stderr: "pipe",
    });
    const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    return { stdout, stderr, code, seconds: (Date.now() - started) / 1000, seen };
  } finally {
    await server.stop(true);
  }
}

describe("keychain prompt", () => {
  test("a keychain read that a person answers after the notice delay succeeds, and the notice goes to stderr only", async () => {
    const result = await whoami({ prompts: true, quickMs: 100, promptMs: 5_000, noticeMs: 100, probeMs: 0, getMs: 600 });
    expect(result.code).toBe(0);
    expect(result.seen).toContain(`Bearer ${ACCESS}`);
    expect(JSON.parse(result.stdout)).toMatchObject({ account: { name: "Acme" } });
    expect(result.stdout).not.toContain("keychain");
    expect(result.stderr.split(NOTICE).length - 1).toBe(1);
  });

  test("a keychain read that answers before the notice delay prints no notice", async () => {
    const result = await whoami({ prompts: true, quickMs: 100, promptMs: 5_000, noticeMs: 1_000, probeMs: 0, getMs: 0 });
    expect(result.code).toBe(0);
    expect(result.stderr).not.toContain(NOTICE);
  });

  test("an unanswered prompt fails after the long bound with a message that names the prompt", async () => {
    const result = await whoami({ prompts: true, quickMs: 100, promptMs: 800, noticeMs: 100, probeMs: 0, getMs: null });
    expect(result.code).not.toBe(0);
    expect(result.stdout).not.toContain(NOTICE);
    expect(result.stdout + result.stderr).toContain("the macOS keychain prompt for secstant was not answered within");
    expect(result.stdout + result.stderr).toContain("run the command again and enter your login password at the prompt");
  });

  test("the availability probe of the missing item keeps the short bound", async () => {
    const result = await whoami({ prompts: true, quickMs: 200, promptMs: 60_000, noticeMs: 100, probeMs: null, getMs: 0 });
    expect(result.code).not.toBe(0);
    expect(result.seconds).toBeLessThan(4);
    expect(result.stdout + result.stderr).toContain("the sign-in is kept in the OS keychain, which cannot be used here");
    expect(result.stderr).not.toContain(NOTICE);
  });

  test("a platform without keychain prompts keeps the short bound for reads", async () => {
    const result = await whoami({ prompts: false, quickMs: 300, promptMs: 60_000, noticeMs: 100, probeMs: 0, getMs: null });
    expect(result.code).not.toBe(0);
    expect(result.seconds).toBeLessThan(4);
    expect(result.stdout + result.stderr).toContain("the OS keychain did not answer in time");
    expect(result.stderr).not.toContain(NOTICE);
  });
});
