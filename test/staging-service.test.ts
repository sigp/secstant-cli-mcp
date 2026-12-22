import { afterAll, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CommandInput } from "../src/kernel/framework";
import { PRODUCTION_SERVICE_URL, ServiceAuth, type SignInOptions } from "../src/service/auth";
import { ServiceContext, scanUrl, serviceArguments, serviceUrlFor, signInConfigFrom } from "../src/service/context";
import { readSignIn, removeCredentials, storedService, writeCredentials } from "../src/service/credentials";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { registerServiceTools, ServiceSession } from "../src/service/mcp";

const STAGING = "https://portal-api.sigpstant.club";
const STAGING_CLIENT = "client_01M261TWVMEP8Q0ANCPC69MJDC";
const PRODUCTION_CLIENT = "client_01M261WKCCW7TTV89FSQSTSXTW";
const WORKOS = "https://api.workos.com";
const ENTRY = resolve(import.meta.dir, "../src/index.ts");

const VARIABLES = ["XDG_CONFIG_HOME", "SECSTANT_CREDENTIALS_STORE", "SECSTANT_SERVICE", "SECSTANT_WORKOS_CLIENT_ID", "SECSTANT_WORKOS_API_URL", "SECSTANT_ACCOUNT"] as const;
const saved = Object.fromEntries(VARIABLES.map((name) => [name, process.env[name]]));
const configHome = mkdtempSync(join(tmpdir(), "secstant-staging-"));
for (const name of VARIABLES) delete process.env[name];
process.env.XDG_CONFIG_HOME = configHome;
process.env.SECSTANT_CREDENTIALS_STORE = "file";

afterAll(() => {
  for (const name of VARIABLES) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name];
  }
  rmSync(configHome, { recursive: true, force: true });
});
beforeEach(() => rmSync(join(configHome, "secstant"), { recursive: true, force: true }));

function serviceWorld(serviceUrl: string) {
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const access = `${encode({ alg: "RS256" })}.${encode({ sub: "user_1", sid: "session_1", exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
  const seen = { clientIds: [] as (string | null)[], serviceUrls: [] as string[] };
  const fetchStub = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.origin === WORKOS) {
      seen.clientIds.push(new URLSearchParams(String(init?.body ?? "")).get("client_id"));
      if (url.pathname === "/user_management/authorize/device") {
        return Response.json({ device_code: "device", user_code: "ABCD-EFGH", verification_uri: "https://auth.example.com/device", verification_uri_complete: "https://auth.example.com/device?user_code=ABCD-EFGH", expires_in: 300, interval: 0.01 });
      }
      return Response.json({ access_token: access, refresh_token: "refresh-1", organization_id: "org_1", user: { id: "user_1", email: "person@example.com", first_name: "P", last_name: "R" } });
    }
    if (url.origin !== serviceUrl) throw new Error(`Unexpected request: ${url.href}`);
    seen.serviceUrls.push(url.pathname);
    if (url.pathname === "/portal/v1/accounts") return Response.json({ error: { code: "not_found", message: "Not found" } }, { status: 404 });
    if (url.pathname === "/portal/v1/company") return Response.json({ user: {}, company: { id: "account-a", name: "Acme" } });
    if (url.pathname === "/portal/v1/me") return Response.json({ workosUserId: "user_1", staff: false });
    throw new Error(`Unexpected service request: ${url.href}`);
  }) as typeof fetch;
  return { fetch: fetchStub, seen };
}

const terminal: SignInOptions = { waitMs: null, openBrowser: false, announce: () => {} };

async function login(service: string): Promise<ReturnType<typeof serviceWorld>["seen"]> {
  const { baseUrl } = new ServiceContext(new CommandInput([], { service })).resolveService();
  const world = serviceWorld(baseUrl);
  await new ServiceAuth(baseUrl, terminal, signInConfigFrom(undefined), { fetch: world.fetch, open: () => true }).signIn(terminal);
  return world.seen;
}

function nextCommand() {
  return new ServiceContext(new CommandInput([], {})).resolveService();
}

describe("staging service", () => {
  test("--service staging resolves to the staging URL and client ID", () => {
    expect(serviceUrlFor("staging")).toBe(STAGING);
    expect(new ServiceContext(new CommandInput([], { service: "staging" })).resolveService()).toEqual({ baseUrl: STAGING, name: "staging", source: "flag" });
    expect(signInConfigFrom(undefined)(STAGING, null)).toMatchObject({ clientId: STAGING_CLIENT, apiUrl: WORKOS });
    expect(serviceArguments(STAGING)).toEqual(["--service", "staging"]);
    expect(scanUrl(STAGING, "scan_1")).toBe("https://portal.sigpstant.club/scans/scan_1");
  });

  test("a staging login needs no client ID or environment variables, and the next command uses staging", async () => {
    const seen = await login("staging");
    expect(seen.clientIds.length).toBeGreaterThan(0);
    expect(seen.clientIds.every((clientId) => clientId === STAGING_CLIENT)).toBe(true);
    expect(seen.serviceUrls).toContain("/portal/v1/company");
    expect(storedService()).toBe(STAGING);
    expect(readSignIn(STAGING)?.clientId).toBe(STAGING_CLIENT);
    expect(nextCommand()).toEqual({ baseUrl: STAGING, name: "staging", source: "login" });
  });

  test("secstant mcp install after a staging login writes no service arguments", async () => {
    await login("staging");
    const bin = mkdtempSync(join(tmpdir(), "secstant-staging-bin-"));
    mkdirSync(join(bin, "empty"), { recursive: true });
    try {
      const child = Bun.spawn([process.execPath, "--no-env-file", ENTRY, "mcp", "install", "--json"], {
        env: { PATH: join(bin, "empty"), HOME: bin, XDG_CONFIG_HOME: configHome, SECSTANT_CREDENTIALS_STORE: "file", SECSTANT_GH_LOGIN: "off" },
        stdout: "pipe",
        stderr: "pipe",
      });
      const out = await new Response(child.stdout).text();
      expect(await child.exited).toBe(0);
      const installed = JSON.parse(out) as { claude_code: string; args: string[] };
      expect(installed.claude_code).toBe("not_found");
      expect(installed.args).toEqual([ENTRY, "mcp"]);
      const server = new ServiceContext(new CommandInput([], {})).resolveService();
      expect(server).toEqual({ baseUrl: STAGING, name: "staging", source: "login" });
    } finally {
      rmSync(bin, { recursive: true, force: true });
    }
  });

  test("a production login switches back from staging", async () => {
    await login("staging");
    const seen = await login("production");
    expect(seen.clientIds.every((clientId) => clientId === PRODUCTION_CLIENT)).toBe(true);
    expect(storedService()).toBe(PRODUCTION_SERVICE_URL);
    expect(nextCommand()).toEqual({ baseUrl: PRODUCTION_SERVICE_URL, name: "production", source: "login" });
    expect(serviceArguments(PRODUCTION_SERVICE_URL)).toEqual([]);
  });

  test("a fresh install with no flag uses production", () => {
    expect(storedService()).toBeNull();
    expect(nextCommand()).toEqual({ baseUrl: PRODUCTION_SERVICE_URL, name: "production", source: "default" });
    expect(signInConfigFrom(undefined)(PRODUCTION_SERVICE_URL, null)).toMatchObject({ clientId: PRODUCTION_CLIENT, apiUrl: WORKOS });
  });

  function notices(service?: string): string[] {
    const context = new ServiceContext(new CommandInput([], service ? { service } : {}));
    const shown: string[] = [];
    spyOn(context, "info").mockImplementation((text: string) => void shown.push(text));
    context.resolveService();
    context.resolveService();
    return shown;
  }

  function stored(organizationId: string) {
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const accessToken = `${encode({ alg: "RS256" })}.${encode({ sub: "user_1", sid: `session_${organizationId}`, exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
    return { clientId: "client_1", apiUrl: WORKOS, accessToken, refreshToken: "refresh-1", organizationId, user: { id: "user_1", email: null, name: null } };
  }

  test("every service other than production is named once in a notice, and production stays silent", async () => {
    expect(notices("staging")).toEqual([`Using service staging (${STAGING})`]);
    expect(notices("http://127.0.0.1:9")).toEqual(["Using service http://127.0.0.1:9"]);
    expect(notices()).toEqual([]);
    expect(notices("production")).toEqual([]);
    await writeCredentials(STAGING, stored("org_1"), true);
    expect(notices()).toEqual([`Using service staging (${STAGING})`]);
  });

  test("a production logout that leaves the staging sign-in as the stored service brings the staging notice", async () => {
    await writeCredentials(STAGING, stored("org_1"), true);
    await writeCredentials(PRODUCTION_SERVICE_URL, stored("org_2"), true);
    expect(notices()).toEqual([]);
    await removeCredentials(PRODUCTION_SERVICE_URL, true);
    expect(storedService()).toBe(STAGING);
    expect(notices()).toEqual([`Using service staging (${STAGING})`]);
  });

  test("an MCP session follows the stored service from one tool call to the next", async () => {
    const origins: string[] = [];
    const network = spyOn(globalThis, "fetch").mockImplementation(
      Object.assign(
        async (input: string | URL | Request) => {
          const url = new URL(String(input instanceof Request ? input.url : input));
          if (url.pathname !== "/portal/v1/company/scans") throw new Error(`Unexpected request: ${url.href}`);
          origins.push(url.origin);
          return Response.json({ scans: [], limit: 20, offset: 0 });
        },
        { preconnect: fetch.preconnect },
      ),
    );
    const server = new McpServer({ name: "staging-test", version: "1" });
    const client = new Client({ name: "staging-test", version: "1" });
    try {
      await writeCredentials(STAGING, stored("org_1"), true);
      registerServiceTools(server, new ServiceSession(new CommandInput([], {})));
      const [local, remote] = InMemoryTransport.createLinkedPair();
      await server.connect(remote);
      await client.connect(local);
      const call = async () => CallToolResultSchema.parse(await client.callTool({ name: "secstant_scan_list", arguments: {} })).isError === true;
      expect(await call()).toBe(false);
      await writeCredentials(PRODUCTION_SERVICE_URL, stored("org_2"), true);
      expect(await call()).toBe(false);
      expect(origins).toEqual([STAGING, PRODUCTION_SERVICE_URL]);
    } finally {
      await client.close();
      await server.close();
      network.mockRestore();
    }
  });
});
