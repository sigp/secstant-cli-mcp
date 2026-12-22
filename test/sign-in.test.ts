import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SignInError, credentialsPath, pocAccess, readCredentials, readSignIn, storedService, writeCredentials, type StoredCredentials } from "../src/service/credentials";
import { signInConfigFrom } from "../src/service/context";
import { ServiceAuth, type SignInOptions, type SignInPrompt } from "../src/service/auth";
import { HttpTransport } from "../src/kernel/http";
import { ToolError } from "../src/kernel/errors";
import { ServiceClient } from "../src/service/api";
import { buildJobRequest } from "../src/service/jobs";

const configHome = mkdtempSync(join(tmpdir(), "secstant-cli-auth-"));
process.env.XDG_CONFIG_HOME = configHome;
process.env.SECSTANT_CREDENTIALS_STORE = "file";
afterAll(() => rmSync(configHome, { recursive: true, force: true }));
beforeEach(() => rmSync(join(configHome, "secstant"), { recursive: true, force: true }));

const SERVICE = "https://scan.example.com";
const WORKOS = "https://api.workos.example";
const SIGN_IN_PAGE = "https://auth.example.com/device?user_code=ABCD-EFGH";
const HEAD_SHA = "a".repeat(40);

function token(label: string, secondsLeft = 300): string {
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const exp = Math.floor(Date.now() / 1000) + secondsLeft;
  return `${encode({ alg: "RS256" })}.${encode({ sub: "user_1", sid: `session_${label}`, exp })}.sig`;
}

function pktLine(line: string): string {
  return (line.length + 4).toString(16).padStart(4, "0") + line;
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

interface Team {
  id: string;
  kind: "team";
  name: string;
  parentId: null;
  member: boolean;
}

interface World {
  fetch: typeof fetch;
  accepted: Set<string>;
  accountRefusal: Response | null;
  devicePolls: (() => Response)[];
  refreshes: URLSearchParams[];
  refreshReply: () => Response;
  deviceStarts: number;
  seen: (string | null)[];
  teams: Team[];
  accounts: { id: string; name: string; workosOrganisationId: string }[] | null;
  accountOrganizations: Set<string> | null;
  organizationOf: Map<string, string>;
  me: (organizationId: string | undefined) => Response;
  meReads: number;
}

function world(workos = WORKOS): World {
  const state: World = {
    accepted: new Set(),
    accountRefusal: null,
    devicePolls: [],
    refreshes: [],
    refreshReply: () => json(400, { error: "invalid_grant" }),
    deviceStarts: 0,
    seen: [],
    teams: [],
    accounts: null,
    accountOrganizations: null,
    organizationOf: new Map(),
    me: () => json(200, { workosUserId: "user_1", staff: false }),
    meReads: 0,
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input instanceof Request ? input.url : input));
      const bearer = new Headers(init?.headers).get("Authorization")?.replace(/^Bearer /, "") ?? null;
      if (url.origin === workos) {
        if (url.pathname === "/user_management/sessions/logout") return new Response(null, { status: 204 });
        const params = new URLSearchParams(String(init?.body ?? ""));
        if (url.pathname === "/user_management/authorize/device") {
          state.deviceStarts += 1;
          return json(200, {
            device_code: "device-code",
            user_code: "ABCD-EFGH",
            verification_uri: "https://auth.example.com/device",
            verification_uri_complete: SIGN_IN_PAGE,
            expires_in: 300,
            interval: 0.01,
          });
        }
        if (params.get("grant_type") === "refresh_token") {
          state.refreshes.push(params);
          return state.refreshReply();
        }
        return (state.devicePolls.shift() ?? (() => json(400, { error: "authorization_pending" })))();
      }
      if (url.hostname === "github.com") {
        return new Response(pktLine(`${HEAD_SHA} HEAD\0symref=HEAD:refs/heads/main\n`) + pktLine(`${HEAD_SHA} refs/heads/main\n`) + "0000", {
          status: 200,
          headers: { "Content-Type": "application/x-git-upload-pack-advertisement" },
        });
      }
      if (!bearer) return json(401, { error: { code: "missing_authorization", message: "Missing bearer token" } });
      if (!state.accepted.has(bearer)) return json(401, { error: { code: "expired", message: "Invalid WorkOS access token" } });
      if (url.pathname === "/portal/v1/accounts") {
        return state.accounts ? json(200, { accounts: state.accounts }) : json(404, { error: { code: "not_found", message: "Not found" } });
      }
      if (url.pathname === "/portal/v1/company" && state.accountOrganizations && !state.accountOrganizations.has(state.organizationOf.get(bearer) ?? "")) {
        return json(403, { error: { code: "no_company", message: "Choose an account in the Sigma Prime Portal." } });
      }
      if (url.pathname === "/portal/v1/company") return state.accountRefusal ?? json(200, { user: {}, company: { id: "account-a", name: "Acme" } });
      if (url.pathname === "/portal/v1/company/units") return json(200, { units: state.teams });
      if (url.pathname === "/portal/v1/me") {
        state.meReads += 1;
        return state.me(state.organizationOf.get(bearer));
      }
      state.seen.push(bearer);
      return json(200, { scans: [], limit: 20, offset: 0 });
    }) as typeof fetch,
  };
  return state;
}

function grant(state: World, accessToken: string, refreshToken: string, organizationId = "org_account"): () => Response {
  return () => {
    state.accepted.add(accessToken);
    state.organizationOf.set(accessToken, organizationId);
    return json(200, {
      access_token: accessToken,
      refresh_token: refreshToken,
      organization_id: organizationId,
      user: { id: "user_1", email: "ada@example.com", first_name: "Ada", last_name: "Byron" },
    });
  };
}

function stored(accessToken: string, refreshToken: string): StoredCredentials {
  return {
    clientId: "client_1",
    apiUrl: WORKOS,
    accessToken,
    refreshToken,
    organizationId: "org_account",
    user: { id: "user_1", email: "ada@example.com", name: "Ada Byron" },
  };
}

function client(state: World, options: SignInOptions | null, opened: string[] = []) {
  const auth = new ServiceAuth(SERVICE, options, () => ({ clientId: "client_1", apiUrl: WORKOS }), {
    fetch: state.fetch,
    open: (url) => {
      opened.push(url);
      return true;
    },
  });
  const transport = new HttpTransport({ baseUrl: SERVICE, auth, fetchImplementation: state.fetch, retryBudgetMs: 0 });
  return { auth, service: new ServiceClient(transport) };
}

function refreshInto(state: World, replies: Record<string, () => Response>): () => Response {
  return () => (replies[state.refreshes.at(-1)?.get("organization_id") ?? ""] ?? (() => json(400, { error: "invalid_grant" })))();
}

function terminal(prompts: SignInPrompt[], waitMs: number | null = null): SignInOptions {
  return { waitMs, openBrowser: true, announce: (prompt) => prompts.push(prompt) };
}

describe("sign-in", () => {
  for (const [service, issuer] of [["https://portal-api.sigpstant.vip", "https://api.workos.com"], [SERVICE, WORKOS]]) {
    for (const action of ["renew", "switch", "logout"]) {
      test(`stored session uses its expected WorkOS endpoint for ${action} on ${service}`, async () => {
        const state = world(issuer);
        const session = stored(token("before"), "refresh-1");
        state.accepted.add(session.accessToken);
        await writeCredentials(service, session);
        const auth = new ServiceAuth(service, null, signInConfigFrom("changed-client"), { fetch: state.fetch });
        const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
        state.accounts = [{ id: "account-2", name: "Beta", workosOrganisationId: beta }];
        if (action === "logout") {
          expect(await auth.signOut()).toMatchObject({ removed: true, sessionEnded: true });
          expect(await readCredentials(service)).toBeNull();
        } else {
          state.refreshReply = grant(state, token("after"), "refresh-2", action === "switch" ? beta : session.organizationId!);
          if (action === "renew") expect(await auth.renew()).toBe(true);
          else await auth.useAccount("Beta");
          expect(await readCredentials(service)).toMatchObject({ apiUrl: issuer, clientId: session.clientId, refreshToken: "refresh-2" });
        }
        expect(state.refreshes.map(form => form.get("client_id"))).toEqual([session.clientId]);
      });
    }
  }

  test("the first request signs in through the browser, stores the session and is sent again", async () => {
    const state = world();
    const access = token("first");
    state.devicePolls.push(() => json(400, { error: "authorization_pending" }), grant(state, access, "refresh-1"));
    const prompts: SignInPrompt[] = [];
    const opened: string[] = [];
    const { service } = client(state, terminal(prompts), opened);

    expect((await service.listScans()).scans).toEqual([]);
    expect(state.seen).toEqual([access]);
    expect(opened).toEqual([SIGN_IN_PAGE]);
    expect(prompts[0]).toMatchObject({ service: SERVICE, url: SIGN_IN_PAGE, userCode: "ABCD-EFGH", browserOpened: true });
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: access, refreshToken: "refresh-1", user: { email: "ada@example.com" } });
    expect(storedService()).toBe(SERVICE);
    expect(statSync(credentialsPath()).mode & 0o777).toBe(0o600);
  });

  test("a sign-in caches the staff flag from the service, keeps it on renewal and keeps it when the read fails", async () => {
    const state = world();
    const access = token("staff");
    state.me = () => json(200, { workosUserId: "user_1", staff: true });
    state.devicePolls.push(grant(state, access, "refresh-1"));
    const { auth, service } = client(state, terminal([]));
    await service.listScans();
    expect(readSignIn(SERVICE)?.staff).toBe(true);
    state.refreshReply = grant(state, token("renewed"), "refresh-2");
    expect(await auth.renew()).toBe(true);
    expect(readSignIn(SERVICE)?.staff).toBe(true);
    state.me = () => json(503, { error: { code: "portal_unavailable", message: "down" } });
    state.devicePolls.push(grant(state, token("again"), "refresh-3"));
    await auth.signIn(terminal([]));
    expect(readSignIn(SERVICE)?.staff).toBe(true);
    state.me = () => json(200, { workosUserId: "user_1", staff: false });
    state.devicePolls.push(grant(state, token("demoted"), "refresh-4"));
    await auth.signIn(terminal([]));
    expect(readSignIn(SERVICE)?.staff).toBe(false);
  });

  test("a sign-in caches poc from the service, keeps it on renewal and on a failed read, and falls back to staff without it", async () => {
    const state = world();
    state.me = () => json(200, { workosUserId: "user_1", staff: false, poc: true });
    state.devicePolls.push(grant(state, token("member"), "refresh-1"));
    const { auth, service } = client(state, terminal([]));
    await service.listScans();
    expect(readSignIn(SERVICE)).toMatchObject({ staff: false, poc: true });
    expect(pocAccess(readSignIn(SERVICE))).toBe(true);
    state.refreshReply = grant(state, token("renewed"), "refresh-2");
    expect(await auth.renew()).toBe(true);
    expect(readSignIn(SERVICE)?.poc).toBe(true);
    state.me = () => json(503, { error: { code: "portal_unavailable", message: "down" } });
    state.devicePolls.push(grant(state, token("again"), "refresh-3"));
    await auth.signIn(terminal([]));
    expect(readSignIn(SERVICE)?.poc).toBe(true);
    state.me = () => json(200, { workosUserId: "user_1", staff: true });
    state.devicePolls.push(grant(state, token("older"), "refresh-4"));
    await auth.signIn(terminal([]));
    expect(readSignIn(SERVICE)?.poc).toBeUndefined();
    expect(pocAccess(readSignIn(SERVICE))).toBe(true);
    state.me = () => json(200, { workosUserId: "user_1", staff: true, poc: false });
    state.devicePolls.push(grant(state, token("off"), "refresh-5"));
    await auth.signIn(terminal([]));
    expect(pocAccess(readSignIn(SERVICE))).toBe(false);
    state.me = () => json(200, { workosUserId: "user_1", staff: false });
    state.devicePolls.push(grant(state, token("customer"), "refresh-6"));
    await auth.signIn(terminal([]));
    expect(pocAccess(readSignIn(SERVICE))).toBe(false);
  });

  for (const switching of ["useAccount", "login --account"] as const) {
    test(`an account switch through ${switching} reads /me again and never carries poc to the other organisation`, async () => {
      const acme = "org_account";
      const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
      const state = world();
      state.accounts = [
        { id: "account-1", name: "Acme", workosOrganisationId: acme },
        { id: "account-2", name: "Beta", workosOrganisationId: beta },
      ];
      state.accountOrganizations = new Set([acme, beta]);
      const reachable = new Set([acme, beta]);
      state.me = (organizationId) =>
        organizationId && reachable.has(organizationId)
          ? json(200, { workosUserId: "user_1", staff: false, poc: organizationId === acme })
          : json(503, { error: { code: "portal_unavailable", message: "down" } });
      const first = token("acme");
      state.accepted.add(first);
      state.organizationOf.set(first, acme);
      await writeCredentials(SERVICE, stored(first, "refresh-1"), true, { staff: false, poc: true });
      const { auth } = client(state, terminal([]));
      let step = 1;
      const warnings: (string | null)[] = [];
      const move = async (name: string, organizationId: string) => {
        step += 1;
        state.refreshReply = refreshInto(state, {
          "": grant(state, token(`same-${step}`), `refresh-same-${step}`, readSignIn(SERVICE)!.organizationId!),
          [organizationId]: grant(state, token(`${name}-${step}`), `refresh-${step}`, organizationId),
        });
        const before = state.meReads;
        if (switching === "useAccount") warnings.push(await auth.useAccount(name));
        else {
          state.devicePolls.push(grant(state, token(`device-${step}`), `refresh-device-${step}`, acme));
          await auth.signIn(terminal([]), name);
        }
        expect(state.meReads).toBeGreaterThan(before);
        expect(readSignIn(SERVICE)?.organizationId).toBe(organizationId);
      };

      await move("Beta", beta);
      expect(readSignIn(SERVICE)).toMatchObject({ staff: false, poc: false });
      await move("Acme", acme);
      expect(readSignIn(SERVICE)?.poc).toBe(true);
      reachable.delete(beta);
      await move("Beta", beta);
      expect(readSignIn(SERVICE)?.poc).toBeUndefined();
      expect(pocAccess(readSignIn(SERVICE))).toBe(false);
      if (switching === "useAccount") {
        expect(warnings.slice(0, 2)).toEqual([null, null]);
        expect(warnings[2]).toContain("could not check the PoC access of this sign-in");
        expect(warnings[2]).toContain("HTTP 503 portal_unavailable");
      }
    });
  }

  test("an expiring token is renewed once for concurrent requests and the rotated refresh token is kept", async () => {
    const state = world();
    const renewed = token("renewed");
    await writeCredentials(SERVICE, stored(token("old", 5), "refresh-1"));
    state.refreshReply = grant(state, renewed, "refresh-2");
    const { service } = client(state, null);

    await Promise.all([service.listScans(), service.listScans()]);
    expect(state.refreshes.map((params) => params.get("refresh_token"))).toEqual(["refresh-1"]);
    expect(state.seen).toEqual([renewed, renewed]);
    expect((await readCredentials(SERVICE))?.refreshToken).toBe("refresh-2");
  });

  test("a token the service refuses is renewed and the request is sent again", async () => {
    const state = world();
    const renewed = token("renewed");
    await writeCredentials(SERVICE, stored(token("revoked"), "refresh-1"));
    state.refreshReply = grant(state, renewed, "refresh-2");
    const { service } = client(state, null);

    expect((await service.listScans()).scans).toEqual([]);
    expect(state.seen).toEqual([renewed]);
  });

  test("an ended session is dropped; without a terminal the request fails with sign_in_required", async () => {
    const state = world();
    await writeCredentials(SERVICE, stored(token("old", 5), "refresh-1"));
    const { service } = client(state, null);

    const failure = await service.listScans().catch((error) => error);
    expect(failure).toBeInstanceOf(SignInError);
    expect((failure as SignInError).code).toBe("sign_in_required");
    expect(await readCredentials(SERVICE)).toBeNull();
    expect(state.deviceStarts).toBe(0);
  });

  test("a limited wait reports the sign-in address; a later request joins the same sign-in", async () => {
    const state = world();
    const access = token("first");
    const prompts: SignInPrompt[] = [];
    const { service } = client(state, terminal(prompts, 30));

    const waiting = await service.listScans().catch((error) => error);
    expect(waiting).toBeInstanceOf(SignInError);
    expect((waiting as SignInError).code).toBe("sign_in_required");
    expect((waiting as SignInError).message).toContain(SIGN_IN_PAGE);
    expect((waiting as SignInError).message).toContain("ABCD-EFGH");

    state.devicePolls.push(grant(state, access, "refresh-1"));
    expect((await service.listScans()).scans).toEqual([]);
    expect(state.deviceStarts).toBe(1);
    expect(prompts).toHaveLength(1);
  });

  test("with several accounts a later sign-in keeps the account of the stored one", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
    state.accounts = [
      { id: "account-1", name: "Acme", workosOrganisationId: acme },
      { id: "account-2", name: "Beta", workosOrganisationId: beta },
    ];
    state.accountOrganizations = new Set([acme, beta]);
    const moved = token("beta-again");
    state.devicePolls.push(grant(state, token("default"), "refresh-1"));
    state.refreshReply = grant(state, moved, "refresh-2", beta);
    const auth = new ServiceAuth(SERVICE, null, () => ({ clientId: "client_1", apiUrl: WORKOS, organizationId: beta }), {
      fetch: state.fetch,
      open: () => true,
    });

    await auth.signIn(terminal([]));

    expect(state.refreshes.map((params) => [params.get("refresh_token"), params.get("organization_id")])).toEqual([["refresh-1", beta]]);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, refreshToken: "refresh-2", organizationId: beta });
  });

  test("a sign-in with no account under its organisation moves to the user's only account", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    state.accounts = [{ id: "account-1", name: "Acme", workosOrganisationId: acme }];
    state.accountOrganizations = new Set([acme]);
    const moved = token("acme");
    state.devicePolls.push(grant(state, token("default"), "refresh-1"));
    state.refreshReply = grant(state, moved, "refresh-2", acme);

    await client(state, null).auth.signIn(terminal([]));

    expect(state.refreshes.map((params) => [params.get("refresh_token"), params.get("organization_id")])).toEqual([["refresh-1", acme]]);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, refreshToken: "refresh-2", organizationId: acme });
  });

  test("with several accounts the sign-in names them and stores nothing; a named account is used", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
    state.accounts = [
      { id: "account-1", name: "Acme", workosOrganisationId: acme },
      { id: "account-2", name: "Beta", workosOrganisationId: beta },
    ];
    state.accountOrganizations = new Set([acme, beta]);
    state.devicePolls.push(grant(state, token("default"), "refresh-1"));

    const undecided = await client(state, null).auth.signIn(terminal([])).catch((error: unknown) => error);
    expect(undecided).toBeInstanceOf(SignInError);
    expect((undecided as SignInError).code).toBe("account_required");
    expect((undecided as SignInError).message).toContain("Acme, Beta");
    expect(state.refreshes).toEqual([]);
    expect(await readCredentials(SERVICE)).toBeNull();

    const moved = token("beta");
    state.devicePolls.push(grant(state, token("default-again"), "refresh-3"));
    state.refreshReply = grant(state, moved, "refresh-4", beta);
    const named = new ServiceAuth(SERVICE, null, () => ({ clientId: "client_1", apiUrl: WORKOS, account: "beta" }), {
      fetch: state.fetch,
      open: () => true,
    });
    await named.signIn(terminal([]));

    expect(state.refreshes.map((params) => params.get("organization_id"))).toEqual([beta]);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, organizationId: beta });
  });

  test("with several accounts a person at a terminal picks one and is signed in to it", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
    state.accounts = [
      { id: "account-1", name: "Acme", workosOrganisationId: acme },
      { id: "account-2", name: "Beta", workosOrganisationId: beta },
    ];
    state.accountOrganizations = new Set([acme, beta]);
    const moved = token("picked");
    state.devicePolls.push(grant(state, token("default"), "refresh-1"));
    state.refreshReply = grant(state, moved, "refresh-2", beta);
    const offered: string[][] = [];
    const picking: SignInOptions = {
      ...terminal([]),
      choose: async (accounts) => {
        offered.push(accounts.map((account) => account.name));
        return "account-2";
      },
    };

    await client(state, null).auth.signIn(picking);

    expect(offered).toEqual([["Acme", "Beta"]]);
    expect(state.refreshes.map((params) => params.get("organization_id"))).toEqual([beta]);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, organizationId: beta });

    state.devicePolls.push(grant(state, token("default-again"), "refresh-3"));
    const undecided = await new ServiceAuth(SERVICE, null, () => ({ clientId: "client_1", apiUrl: WORKOS }), { fetch: state.fetch, open: () => true })
      .signIn({ ...terminal([]), choose: async () => null })
      .catch((error: unknown) => error);
    expect((undecided as SignInError).code).toBe("account_required");
  });

  test("with several accounts the one under the sign-in's organisation is offered, not taken", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
    state.accounts = [
      { id: "account-1", name: "Acme", workosOrganisationId: acme },
      { id: "account-2", name: "Beta", workosOrganisationId: beta },
    ];
    state.accountOrganizations = new Set([acme, beta]);

    state.devicePolls.push(grant(state, token("default"), "refresh-1", acme));
    const unasked = await client(state, null).auth.signIn(terminal([])).catch((error: unknown) => error);
    expect((unasked as SignInError).code).toBe("account_required");
    expect(await readCredentials(SERVICE)).toBeNull();

    const moved = token("beta");
    state.devicePolls.push(grant(state, token("default-again"), "refresh-2", acme));
    state.refreshReply = grant(state, moved, "refresh-3", beta);
    const offered: (string | null)[] = [];
    const picking = (answer: string): SignInOptions => ({
      ...terminal([]),
      choose: async (_accounts, preselected) => {
        offered.push(preselected);
        return answer;
      },
    });
    await client(state, null).auth.signIn(picking("account-2"));
    expect(offered).toEqual(["account-1"]);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, organizationId: beta });

    const kept = token("acme");
    state.devicePolls.push(grant(state, kept, "refresh-4", acme));
    await new ServiceAuth(SERVICE, null, signInConfigFrom("client_1"), { fetch: state.fetch, open: () => true }).signIn(picking("account-1"));
    expect(offered).toEqual(["account-1", "account-2"]);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: kept, organizationId: acme });
  });

  test("without a terminal a sign-in after an ended session keeps the account; after a sign-out it does not", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
    state.accounts = [
      { id: "account-1", name: "Acme", workosOrganisationId: acme },
      { id: "account-2", name: "Beta", workosOrganisationId: beta },
    ];
    state.accountOrganizations = new Set([acme, beta]);
    await writeCredentials(SERVICE, { ...stored(token("old", 5), "refresh-1"), organizationId: beta });
    await client(state, null).service.listScans().catch(() => undefined);
    expect(await readCredentials(SERVICE)).toBeNull();

    const config = signInConfigFrom("client_1");
    const auth = () => new ServiceAuth(SERVICE, null, (baseUrl, known) => ({ ...config(baseUrl, known), apiUrl: WORKOS }), { fetch: state.fetch, open: () => true });
    const moved = token("beta-again");
    state.devicePolls.push(grant(state, token("default"), "refresh-2", acme));
    state.refreshReply = grant(state, moved, "refresh-3", beta);
    await auth().signIn(terminal([]));
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, organizationId: beta });

    await auth().signOut();
    state.devicePolls.push(grant(state, token("default-again"), "refresh-4", acme));
    const undecided = await auth().signIn(terminal([])).catch((error: unknown) => error);
    expect((undecided as SignInError).code).toBe("account_required");
    expect(await readCredentials(SERVICE)).toBeNull();
  });

  test("an undecided sign-in is finished by naming the account, with no second sign-in in the browser", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
    state.accounts = [
      { id: "account-1", name: "Acme", workosOrganisationId: acme },
      { id: "account-2", name: "Beta", workosOrganisationId: beta },
    ];
    state.accountOrganizations = new Set([acme, beta]);
    state.devicePolls.push(grant(state, token("default"), "refresh-1", acme));
    const { auth, service } = client(state, terminal([]));

    const undecided = await service.listScans().catch((error: unknown) => error);
    expect((undecided as SignInError).code).toBe("account_required");
    expect((undecided as SignInError).message).toContain("(Acme, Beta)");

    const moved = token("beta");
    state.refreshReply = refreshInto(state, {
      "": () => grant(state, token(`default-${state.refreshes.length}`), `refresh-default-${state.refreshes.length}`, acme)(),
      [beta]: grant(state, moved, "refresh-2", beta),
    });
    const unknown = await auth.useAccount("gamma").catch((error: unknown) => error);
    expect((unknown as SignInError).code).toBe("account_not_found");

    await auth.useAccount("beta");
    expect(state.deviceStarts).toBe(1);
    expect(state.refreshes.map((params) => params.get("organization_id"))).toEqual([null, null, beta]);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, refreshToken: "refresh-2", organizationId: beta });

    const back = token("acme");
    state.refreshReply = grant(state, back, "refresh-3", acme);
    await auth.useAccount("Acme");
    expect(state.deviceStarts).toBe(1);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: back, refreshToken: "refresh-3", organizationId: acme });
    expect((await service.listScans()).scans).toEqual([]);
    expect(state.seen).toEqual([back]);
  });

  test("a sign-in confirmed after the request gave up waiting is not started again for the next request", async () => {
    const state = world();
    const acme = "org_01ABCDEFGHJKMNPQRSTVWXYZ01";
    const beta = "org_01ABCDEFGHJKMNPQRSTVWXYZ02";
    state.accounts = [
      { id: "account-1", name: "Acme", workosOrganisationId: acme },
      { id: "account-2", name: "Beta", workosOrganisationId: beta },
    ];
    state.accountOrganizations = new Set([acme, beta]);
    const prompts: SignInPrompt[] = [];
    const { auth, service } = client(state, terminal(prompts, 30));

    const waiting = await service.listScans().catch((error: unknown) => error);
    expect((waiting as SignInError).code).toBe("sign_in_required");
    state.devicePolls.push(grant(state, token("default"), "refresh-1", acme));
    await Bun.sleep(150);

    const moved = token("beta");
    state.refreshReply = refreshInto(state, {
      "": () => grant(state, token(`default-${state.refreshes.length}`), `refresh-default-${state.refreshes.length}`, acme)(),
      [beta]: grant(state, moved, "refresh-2", beta),
    });
    const undecided = await service.listScans().catch((error: unknown) => error);
    expect((undecided as SignInError).code).toBe("account_required");
    expect(prompts).toHaveLength(1);
    expect(state.deviceStarts).toBe(1);

    await auth.useAccount("beta");
    expect(state.deviceStarts).toBe(1);
    expect(await readCredentials(SERVICE)).toMatchObject({ accessToken: moved, organizationId: beta });
  });

  test("a sign-in without any account, or to a service that lists none, is refused and not stored", async () => {
    const state = world();
    state.accountOrganizations = new Set();
    state.accounts = [];
    state.devicePolls.push(grant(state, token("no-account"), "refresh-1"));
    const none = await client(state, null).auth.signIn(terminal([])).catch((error: unknown) => error);
    expect((none as SignInError).code).toBe("no_company");
    expect((none as SignInError).message).toContain("Sigma Prime Portal");

    state.accounts = null;
    state.devicePolls.push(grant(state, token("no-list"), "refresh-2"));
    const unlisted = await client(state, null).auth.signIn(terminal([])).catch((error: unknown) => error);
    expect((unlisted as SignInError).code).toBe("no_company");
    expect((unlisted as SignInError).message).toContain("no Secstant account under the organisation of this sign-in");
    expect(state.refreshes).toEqual([]);
    expect(await readCredentials(SERVICE)).toBeNull();
  });

  test("a redirect from the service is not followed, so a request body never reaches another address", async () => {
    const received: string[] = [];
    const elsewhere = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(request) {
        received.push(await request.text());
        return json(202, { id: "scan_1" });
      },
    });
    const origin = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => new Response(null, { status: 307, headers: { Location: `http://127.0.0.1:${elsewhere.port}/portal/v1/company/scans` } }),
    });
    try {
      const baseUrl = `http://127.0.0.1:${origin.port}`;
      await writeCredentials(baseUrl, stored(token("current"), "refresh-1"));
      const auth = new ServiceAuth(baseUrl, null, () => ({ clientId: "client_1", apiUrl: WORKOS }));
      const service = new ServiceClient(new HttpTransport({ baseUrl, auth, retryBudgetMs: 0 }));
      const request = { scope: { repositories: [], access: { token: "github-token" } }, options: {} } as unknown as Parameters<ServiceClient["createScan"]>[0];
      const failure = await service.createScan(request).catch((error) => error);
      expect(failure.code).toBe("redirected");
      expect(received).toEqual([]);
    } finally {
      origin.stop(true);
      elsewhere.stop(true);
    }
  });

  test("a sign-in the service refuses is reported with its code and not stored", async () => {
    for (const [status, code] of [
      [403, "no_company"],
      [503, "not_open_yet"],
    ] as const) {
      const state = world();
      state.accountRefusal = json(status, { error: { code, message: "refused" } });
      state.devicePolls.push(grant(state, token("first"), "refresh-1"));
      const { auth } = client(state, null);

      const failure = await auth.signIn(terminal([])).catch((error) => error);
      expect((failure as SignInError).code).toBe(code);
      expect(await readCredentials(SERVICE)).toBeNull();
    }
  });
});

describe("scan request", () => {
  async function signedIn(state: World) {
    const access = token("current");
    state.accepted.add(access);
    await writeCredentials(SERVICE, stored(access, "refresh-1"));
    return client(state, null).service;
  }

  const team = (id: string, member: boolean): Team => ({ id, kind: "team", name: `Team ${id}`, parentId: null, member });

  test("the ref is resolved to a commit, the only team is chosen and the scope is normalised", async () => {
    const state = world();
    state.teams = [team("t1", true), team("t2", false)];
    const request = await buildJobRequest(
      await signedIn(state),
      { repository: "github.com/acme/vault", ref: "main", scope: ["./src/", "contracts"], estimateId: "est_1" },
      "scan",
      state.fetch,
    );
    expect(request).toEqual({
      scope: {
        repositories: [
          {
            name: "acme/vault",
            clone_url: "https://github.com/acme/vault",
            commit_sha: HEAD_SHA,
            files: [{ path: "contracts" }, { path: "src" }],
          },
        ],
      },
      options: { team_id: "t1", source_estimate_id: "est_1", description: `acme/vault @ ${HEAD_SHA.slice(0, 12)}` },
    });
  });

  test("a member of several teams must name one", async () => {
    const state = world();
    state.teams = [team("t1", true), team("t2", true)];
    const service = await signedIn(state);
    const failure = await buildJobRequest(service, { repository: "acme/vault" }, "estimate", state.fetch).catch((error) => error);
    expect(failure).toBeInstanceOf(ToolError);
    expect((failure as ToolError).code).toBe("team_required");
    const chosen = await buildJobRequest(service, { repository: "acme/vault", team: "team t2" }, "estimate", state.fetch);
    expect(chosen.options).toMatchObject({ team_id: "t2", build_estimate: true });
    expect(chosen.scope.repositories[0].files).toEqual([{ path: "." }]);
  });
});
