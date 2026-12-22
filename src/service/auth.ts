import { delay, errorMessageOf, isSecureUrl, normalizeBaseUrl, type RequestAuth } from "../kernel/http";
import { openBrowser } from "../kernel/output";
import {
  SignInError,
  accessFlagsOf,
  pocAccess,
  readCredentials,
  readSignIn,
  removeCredentials,
  withCredentialsLock,
  writeCredentials,
  writeAccessFlags,
  type AccessFlags,
  type SignedInUser,
  type StoredCredentials,
  type StoredSignIn,
} from "./credentials";

export const PRODUCTION_SERVICE_URL = "https://portal-api.sigpstant.vip";
const WORKOS_API_URL = "https://api.workos.com";

export function serviceLabel(baseUrl: string, address: string = baseUrl): string {
  return normalizeBaseUrl(baseUrl) === PRODUCTION_SERVICE_URL ? "Secstant" : address;
}

export function workosApiUrl(baseUrl: string, configured?: string): string {
  return normalizeBaseUrl(baseUrl) === PRODUCTION_SERVICE_URL ? WORKOS_API_URL : configured || WORKOS_API_URL;
}

export interface SignInConfig {
  clientId: string;
  apiUrl: string;
  organizationId?: string | null;
  account?: string | null;
}

interface ListedAccount {
  id: string;
  name: string;
  workosOrganisationId: string;
}

interface DeviceAuthorization {
  deviceCode: string;
  userCode: string;
  verificationUri: string;
  verificationUriComplete: string;
  expiresAt: number;
  intervalMs: number;
}

interface TokenGrant {
  accessToken: string;
  refreshToken: string;
  organizationId: string | null;
  user: SignedInUser;
}

interface AccessTokenClaims {
  expiresAt: number;
  sessionId: string | null;
}

interface WorkosDeps {
  fetch: typeof fetch;
  now: () => number;
  sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
}

export interface SignInPrompt {
  service: string;
  url: string;
  userCode: string;
  expiresAt: number;
  browserOpened: boolean;
}

export interface AccountChoice {
  id: string;
  name: string;
}

export interface SignInOptions {
  waitMs: number | null;
  openBrowser: boolean;
  announce(prompt: SignInPrompt): void;
  completed?(user: SignedInUser, account: string | null): void;
  accountHint?: string;
  // Asks the person which of several accounts to use; resolves to its id, or null when undecided.
  choose?(accounts: AccountChoice[], preselected: string | null): Promise<string | null>;
}

interface ServiceAuthDeps extends WorkosDeps {
  open: (url: string) => boolean;
}

type SignInConfigResolver = (baseUrl: string, stored: StoredSignIn | null) => SignInConfig;

interface SignOutResult {
  removed: boolean;
  sessionEnded: boolean;
  tokensRemoved: boolean;
}

interface PendingSignIn {
  prompt: SignInPrompt | null;
  done: Promise<SignedInUser>;
}

interface Admitted {
  user: SignedInUser;
  account: string | null;
}

const defaultWorkosDeps: WorkosDeps = { fetch, now: Date.now, sleep: delay };

const REQUEST_TIMEOUT_MS = 15_000;
const SLOW_DOWN_MS = 5_000;
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const SECRET_PARAMS = ["refresh_token", "device_code"];

const REFRESH_WINDOW_MS = 60_000;
const ACCOUNT_TIMEOUT_MS = 15_000;
const SAVE_ATTEMPTS = 3;
const SAVE_RETRY_MS = 200;
const BEARER_PREFIX = "Bearer ";
const ACCOUNT_PATH = "/portal/v1/company";
const ME_PATH = "/portal/v1/me";
const ACCOUNTS_PATH = "/portal/v1/accounts";

class WorkosError extends Error {
  override name = "WorkosError";
  readonly status: number | null;
  readonly code: string | null;

  constructor(status: number | null, code: string | null, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }

  get grantRejected(): boolean {
    return this.code === "invalid_grant" && this.status !== null && this.status >= 400 && this.status < 500;
  }
}

function text(value: unknown): string | null {
  return typeof value === "string" && value ? value : null;
}

function withoutSecrets(message: string, params: Record<string, string>): string {
  let cleaned = message;
  for (const key of SECRET_PARAMS) {
    const secret = params[key];
    if (secret) cleaned = cleaned.split(secret).join("[redacted]");
  }
  return cleaned;
}

async function postForm(
  deps: WorkosDeps,
  url: string,
  params: Record<string, string>,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  let response: Response;
  try {
    response = await deps.fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: new URLSearchParams(params).toString(),
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new WorkosError(
      null,
      "unreachable",
      withoutSecrets(`cannot reach ${url}: ${error instanceof Error ? error.message : String(error)}`, params),
    );
  }
  const raw = await response.text().catch(() => "");
  let body: Record<string, unknown> = {};
  try {
    const parsed = raw ? JSON.parse(raw) : {};
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) body = parsed as Record<string, unknown>;
  } catch {
    body = {};
  }
  if (!response.ok) {
    throw new WorkosError(
      response.status,
      text(body.error) ?? text(body.code),
      withoutSecrets(text(body.error_description) ?? text(body.message) ?? `HTTP ${response.status}`, params),
    );
  }
  return body;
}

function grantFrom(body: Record<string, unknown>): TokenGrant {
  const accessToken = text(body.access_token);
  const refreshToken = text(body.refresh_token);
  const user = body.user as Record<string, unknown> | null | undefined;
  const userId = user && typeof user === "object" ? text(user.id) : null;
  if (!accessToken || !refreshToken || !user || !userId) {
    throw new WorkosError(null, "malformed", "the sign-in response is missing a token or the user");
  }
  const name = [text(user.first_name), text(user.last_name)].filter(Boolean).join(" ").trim();
  return {
    accessToken,
    refreshToken,
    organizationId: text(body.organization_id),
    user: { id: userId, email: text(user.email), name: name || null },
  };
}

export function accessTokenClaims(accessToken: string): AccessTokenClaims {
  try {
    const payload = JSON.parse(Buffer.from(accessToken.split(".")[1] ?? "", "base64url").toString("utf-8")) as Record<string, unknown>;
    return {
      expiresAt: typeof payload.exp === "number" ? payload.exp * 1000 : 0,
      sessionId: text(payload.sid),
    };
  } catch {
    return { expiresAt: 0, sessionId: null };
  }
}

async function startDeviceAuthorization(config: SignInConfig, deps: WorkosDeps): Promise<DeviceAuthorization> {
  const body = await postForm(deps, `${config.apiUrl}/user_management/authorize/device`, { client_id: config.clientId });
  const deviceCode = text(body.device_code);
  const userCode = text(body.user_code);
  const verificationUri = text(body.verification_uri);
  if (!deviceCode || !userCode || !verificationUri) {
    throw new WorkosError(null, "malformed", "the device authorization response is incomplete");
  }
  const seconds = (value: unknown, fallback: number) => (typeof value === "number" && value > 0 ? value : fallback);
  return {
    deviceCode,
    userCode,
    verificationUri,
    verificationUriComplete: text(body.verification_uri_complete) ?? verificationUri,
    expiresAt: deps.now() + seconds(body.expires_in, 300) * 1000,
    intervalMs: seconds(body.interval, 5) * 1000,
  };
}

async function pollDeviceGrant(
  config: SignInConfig,
  device: DeviceAuthorization,
  deps: WorkosDeps,
  signal?: AbortSignal,
): Promise<TokenGrant> {
  let intervalMs = device.intervalMs;
  for (;;) {
    await deps.sleep(intervalMs, signal);
    if (deps.now() > device.expiresAt) throw new SignInError("sign_in_expired", "the sign-in was not completed in time");
    try {
      return grantFrom(
        await postForm(
          deps,
          `${config.apiUrl}/user_management/authenticate`,
          { grant_type: DEVICE_GRANT, device_code: device.deviceCode, client_id: config.clientId },
          signal,
        ),
      );
    } catch (error) {
      if (!(error instanceof WorkosError)) throw error;
      if (error.code === "authorization_pending" || error.code === "unreachable") continue;
      if (error.code === "slow_down") {
        intervalMs += SLOW_DOWN_MS;
        continue;
      }
      if (error.code === "access_denied") throw new SignInError("sign_in_denied", "the sign-in was declined in the browser");
      if (error.code === "expired_token") throw new SignInError("sign_in_expired", "the sign-in was not completed in time");
      throw new SignInError("sign_in_failed", `the sign-in failed: ${error.message}`);
    }
  }
}

async function refreshGrant(
  config: SignInConfig,
  refreshToken: string,
  organizationId: string | null,
  deps: WorkosDeps,
): Promise<TokenGrant> {
  return grantFrom(
    await postForm(deps, `${config.apiUrl}/user_management/authenticate`, {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: config.clientId,
      ...(organizationId ? { organization_id: organizationId } : {}),
    }),
  );
}

async function endSession(config: SignInConfig, sessionId: string, deps: WorkosDeps): Promise<boolean> {
  const url = new URL(`${config.apiUrl}/user_management/sessions/logout`);
  url.searchParams.set("session_id", sessionId);
  try {
    const response = await deps.fetch(url, { redirect: "manual", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    await response.body?.cancel().catch(() => undefined);
    return response.status < 400;
  } catch {
    return false;
  }
}

function signInPending(prompt: SignInPrompt): SignInError {
  return new SignInError(
    "sign_in_required",
    `Sign-in to Secstant is waiting in the browser. Ask the user to open ${prompt.url} and confirm code ${prompt.userCode}, then call the tool again.`,
  );
}

// Only stop this request's wait. Another request can share the refresh or device grant.
async function awaitAuth<T>(work: Promise<T>, signal?: AbortSignal, prompt?: SignInPrompt | null): Promise<T> {
  if (!signal) return work;
  const interrupted = Promise.withResolvers<never>();
  const abort = () => {
    interrupted.reject(prompt && signal.reason?.name === "TimeoutError" ? signInPending(prompt) : signal.reason);
  };
  signal.addEventListener("abort", abort, { once: true });
  if (signal.aborted) abort();
  try {
    return await Promise.race([work, interrupted.promise]);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

export class ServiceAuth implements RequestAuth {
  readonly redirect = "manual" as const;
  readonly baseUrl: string;
  private readonly options: SignInOptions | null;
  private readonly config: SignInConfigResolver;
  private readonly deps: ServiceAuthDeps;
  private pending: Promise<PendingSignIn> | null = null;
  private undecided: StoredCredentials | null = null;

  constructor(
    baseUrl: string,
    options: SignInOptions | null,
    config: SignInConfigResolver,
    deps: Partial<ServiceAuthDeps> = {},
  ) {
    this.baseUrl = baseUrl;
    this.options = options;
    this.config = config;
    this.deps = { ...defaultWorkosDeps, open: openBrowser, ...deps };
  }

  stored(): StoredSignIn | null {
    return readSignIn(this.baseUrl);
  }

  private async credentials(): Promise<StoredCredentials | null> {
    const stored = await readCredentials(this.baseUrl);
    return stored && { ...stored, apiUrl: workosApiUrl(this.baseUrl, stored.apiUrl) };
  }

  async accessExpiry(): Promise<number | null> {
    const stored = await this.credentials();
    return stored ? accessTokenClaims(stored.accessToken).expiresAt : null;
  }

  async renew(): Promise<boolean> {
    const stored = await this.credentials();
    return stored !== null && (await this.refresh(stored.accessToken)) !== null;
  }

  async authorization(): Promise<string | null> {
    const stored = await this.credentials();
    if (!stored) return null;
    const usable =
      accessTokenClaims(stored.accessToken).expiresAt - this.deps.now() > REFRESH_WINDOW_MS
        ? stored
        : await this.refresh(stored.accessToken);
    return usable ? `${BEARER_PREFIX}${usable.accessToken}` : null;
  }

  async headers(signal?: AbortSignal): Promise<Record<string, string>> {
    const authorization = await awaitAuth(this.authorization(), signal);
    return authorization ? { Authorization: authorization } : {};
  }

  refused(response: Response): boolean {
    return response.status === 401;
  }

  async recover(sent: Record<string, string>, signal?: AbortSignal): Promise<boolean> {
    signal?.throwIfAborted();
    const authorization = sent.Authorization;
    if (authorization?.startsWith(BEARER_PREFIX) && (await awaitAuth(this.refresh(authorization.slice(BEARER_PREFIX.length)), signal))) return true;
    await this.signIn(this.interactive(), undefined, signal);
    return true;
  }

  private interactive(): SignInOptions {
    if (!this.options) throw new SignInError("sign_in_required", `not signed in to ${serviceLabel(this.baseUrl)}, run: secstant login`);
    return this.options;
  }

  private refresh(staleAccessToken: string): Promise<StoredCredentials | null> {
    return withCredentialsLock(async () => {
      const stored = await this.credentials();
      if (!stored) return null;
      if (stored.accessToken !== staleAccessToken) return stored;
      let grant: TokenGrant;
      try {
        grant = await refreshGrant(stored, stored.refreshToken, null, this.deps);
      } catch (error) {
        if (!(error instanceof WorkosError && error.grantRejected)) {
          throw new SignInError(
            "sign_in_unavailable",
            `renewing the sign-in failed: ${errorMessageOf(error)}, when this persists run: secstant login`,
          );
        }
        const latest = await this.credentials();
        if (latest && latest.refreshToken !== stored.refreshToken) return latest;
        await removeCredentials(this.baseUrl);
        return null;
      }
      const next: StoredCredentials = { ...stored, ...grant };
      await this.keep(next);
      return next;
    });
  }

  private async keep(renewed: StoredCredentials): Promise<void> {
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await writeCredentials(this.baseUrl, renewed);
      } catch (error) {
        if (attempt >= SAVE_ATTEMPTS) {
          throw new SignInError(
            "credentials_not_saved",
            `the sign-in was renewed but could not be saved: ${errorMessageOf(error)}, run: secstant login`,
          );
        }
        await this.deps.sleep(SAVE_RETRY_MS);
      }
    }
  }

  async signIn(options: SignInOptions, account?: string, signal?: AbortSignal): Promise<SignedInUser> {
    signal?.throwIfAborted();
    if (!this.pending) {
      const attempt = this.begin(options, account);
      this.pending = attempt;
      attempt
        .then((started) => started.done)
        .catch(() => undefined)
        .finally(() => {
          if (this.pending === attempt) this.pending = null;
        });
    }
    const started = await awaitAuth(this.pending, signal);
    const { prompt } = started;
    if (options.waitMs === null || !prompt) return awaitAuth(started.done, signal, prompt);
    const timer = new AbortController();
    const timedOut = this.deps.sleep(options.waitMs, timer.signal).then(
      () => null,
      () => null,
    );
    try {
      const user = await awaitAuth(Promise.race([started.done, timedOut]), signal, prompt);
      if (user) return user;
    } finally {
      timer.abort();
    }
    throw signInPending(prompt);
  }

  async useAccount(account: string): Promise<string | null> {
    await this.authorization();
    const before = pocAccess(this.stored());
    const switched = await withCredentialsLock(async () => {
      const stored = await this.credentials();
      if (!stored) return null;
      const accounts = await this.accounts(stored.accessToken);
      if (!accounts) throw new SignInError("accounts_unavailable", `${serviceLabel(this.baseUrl)} does not list accounts`);
      const chosen = this.named(accounts, account);
      if (chosen.workosOrganisationId === stored.organizationId) return { current: stored, moved: false };
      const moved = { ...stored, ...(await this.move(stored, chosen)) };
      await writeCredentials(this.baseUrl, moved, true);
      return { current: moved, moved: true };
    });
    if (!switched) {
      await this.signIn(this.interactive(), account);
      return null;
    }
    if (!switched.moved && this.stored()?.poc !== undefined) return null;
    const read = await this.readAccessFlags(switched.current);
    if (typeof read !== "string") {
      await writeAccessFlags(this.baseUrl, switched.current, read);
      return null;
    }
    if (!before || pocAccess(this.stored())) return null;
    return `could not check the PoC access of this sign-in (${read}), the PoC tools stay hidden until the account switch is repeated, secstant login runs or the MCP server restarts`;
  }

  async signOut(): Promise<SignOutResult> {
    this.undecided = null;
    const removed = await withCredentialsLock(async () => {
      const signedIn = this.stored() !== null;
      const credentials = signedIn ? await this.credentials().catch(() => null) : null;
      const tokensRemoved = await removeCredentials(this.baseUrl, true);
      return signedIn ? { credentials, tokensRemoved } : null;
    });
    if (!removed) return { removed: false, sessionEnded: false, tokensRemoved: true };
    const { credentials, tokensRemoved } = removed;
    return { removed: true, sessionEnded: credentials !== null && (await this.endSession(credentials)), tokensRemoved };
  }

  private async endSession(credentials: StoredCredentials): Promise<boolean> {
    const { sessionId } = accessTokenClaims(credentials.accessToken);
    if (!sessionId || !(await endSession(credentials, sessionId, this.deps))) return false;
    try {
      await refreshGrant(credentials, credentials.refreshToken, null, this.deps);
      return false;
    } catch (error) {
      return error instanceof WorkosError && error.grantRejected;
    }
  }

  private async begin(options: SignInOptions, account?: string): Promise<PendingSignIn> {
    if (!isSecureUrl(this.baseUrl)) {
      throw new SignInError(
        "insecure_service",
        `${this.baseUrl} is neither HTTPS nor a loopback address`,
      );
    }
    const config = this.config(this.baseUrl, this.stored());
    if (!isSecureUrl(config.apiUrl)) throw new SignInError("insecure_service", `${config.apiUrl} is not HTTPS`);
    const wanted = account ?? config.account ?? null;
    const last = config.organizationId ?? null;
    const completed = ({ user, account: entered }: Admitted) => {
      options.completed?.(user, entered);
      return user;
    };
    const identified = await this.identified();
    if (identified) return { prompt: null, done: this.admit(identified, wanted, last, options).then(completed) };
    let device;
    try {
      device = await startDeviceAuthorization(config, this.deps);
    } catch (error) {
      throw new SignInError("sign_in_unavailable", `starting the sign-in failed: ${errorMessageOf(error)}`);
    }
    if (!isSecureUrl(device.verificationUriComplete) || !isSecureUrl(device.verificationUri)) {
      throw new SignInError("sign_in_unavailable", "the sign-in page is not HTTPS");
    }
    const prompt: SignInPrompt = {
      service: this.baseUrl,
      url: device.verificationUriComplete,
      userCode: device.userCode,
      expiresAt: device.expiresAt,
      browserOpened: options.openBrowser && this.deps.open(device.verificationUriComplete),
    };
    options.announce(prompt);
    const done = pollDeviceGrant(config, device, this.deps)
      .then((grant) => this.admit({ clientId: config.clientId, apiUrl: config.apiUrl, ...grant }, wanted, last, options))
      .then(completed);
    return { prompt, done };
  }

  // A device sign-in is issued for the user's default WorkOS organisation and the device page
  // offers no choice. The Secstant account can sit under another one, so the account is chosen
  // from the service's list and the session moves to its organisation before it is stored.
  // Later renewals keep the organisation.
  private async admit(session: StoredCredentials, wanted: string | null, last: string | null, options: SignInOptions): Promise<Admitted> {
    const accounts = await this.accounts(session.accessToken);
    if (!accounts) {
      if (wanted) throw new SignInError("accounts_unavailable", `${serviceLabel(this.baseUrl)} does not list accounts`);
      await this.accept(session);
      return { user: session.user, account: null };
    }
    this.undecided = session;
    const chosen = wanted ? this.named(accounts, wanted) : await this.pick(accounts, session.organizationId, last, options);
    if (!chosen) {
      throw new SignInError(
        "account_required",
        `this sign-in has ${accounts.length} Secstant accounts (${accounts.map((account) => account.name).join(", ")}), ${options.accountHint ?? "run: secstant login --account <name>"}`,
      );
    }
    this.undecided = null;
    await this.accept(chosen.workosOrganisationId === session.organizationId ? session : { ...session, ...(await this.move(session, chosen)) });
    return { user: session.user, account: chosen.name };
  }

  private async identified(): Promise<StoredCredentials | null> {
    const session = this.undecided;
    this.undecided = null;
    if (!session) return null;
    try {
      return { ...session, ...(await refreshGrant(session, session.refreshToken, null, this.deps)) };
    } catch {
      return null;
    }
  }

  private async pick(
    accounts: ListedAccount[],
    sessionOrganization: string | null,
    last: string | null,
    options: SignInOptions,
  ): Promise<ListedAccount | null> {
    if (accounts.length === 0) {
      throw new SignInError("no_company", "this sign-in has no Secstant account, create or join one in the Sigma Prime Portal, then run: secstant login");
    }
    if (accounts.length === 1) return accounts[0];
    const under = (organization: string | null) => accounts.find((account) => account.workosOrganisationId === organization) ?? null;
    const previous = under(last);
    if (!options.choose) return previous;
    const offered = previous ?? under(sessionOrganization);
    const picked = await options.choose(accounts.map(({ id, name }) => ({ id, name })), offered?.id ?? null);
    return accounts.find((account) => account.id === picked) ?? null;
  }

  private named(accounts: ListedAccount[], wanted: string): ListedAccount {
    const name = wanted.trim().toLowerCase();
    const matches = accounts.filter((account) => account.id.toLowerCase() === name || account.name.toLowerCase() === name);
    if (matches.length !== 1) {
      throw new SignInError(
        "account_not_found",
        `no single Secstant account matches ${wanted}, this sign-in has: ${accounts.map((account) => account.name).join(", ") || "none"}`,
      );
    }
    return matches[0];
  }

  private async move(session: StoredCredentials, chosen: ListedAccount): Promise<TokenGrant> {
    try {
      return await refreshGrant(session, session.refreshToken, chosen.workosOrganisationId, this.deps);
    } catch (error) {
      throw new SignInError("organization_unavailable", `the sign-in cannot use account ${chosen.name}: ${errorMessageOf(error)}`);
    }
  }

  // The user's own accounts, or null when the service does not offer the list.
  private async accounts(accessToken: string): Promise<ListedAccount[] | null> {
    try {
      const response = await this.deps.fetch(`${this.baseUrl}${ACCOUNTS_PATH}`, {
        headers: { Accept: "application/json", Authorization: `${BEARER_PREFIX}${accessToken}` },
        redirect: "manual",
        signal: AbortSignal.timeout(ACCOUNT_TIMEOUT_MS),
      });
      if (!response.ok) return null;
      const body = (await response.json()) as { accounts?: unknown };
      if (!Array.isArray(body.accounts)) return null;
      return body.accounts.filter(
        (account): account is ListedAccount =>
          typeof account?.id === "string" && typeof account?.name === "string" && typeof account?.workosOrganisationId === "string",
      );
    } catch {
      return null;
    }
  }

  private async accept(credentials: StoredCredentials): Promise<void> {
    const url = `${this.baseUrl}${ACCOUNT_PATH}`;
    let response: Response;
    try {
      response = await this.deps.fetch(url, {
        headers: { Accept: "application/json", Authorization: `${BEARER_PREFIX}${credentials.accessToken}` },
        signal: AbortSignal.timeout(ACCOUNT_TIMEOUT_MS),
      });
    } catch (error) {
      throw new SignInError("sign_in_unavailable", `cannot reach ${serviceLabel(this.baseUrl, url)}: ${errorMessageOf(error)}`);
    }
    if (!response.ok) {
      const body = (await response.json().catch(() => null)) as { error?: { code?: unknown; message?: unknown } } | null;
      const code = typeof body?.error?.code === "string" ? body.error.code : `http_${response.status}`;
      const detail = (typeof body?.error?.message === "string" ? body.error.message : `HTTP ${response.status}`)
        .split(credentials.accessToken)
        .join("[redacted]");
      const hints: Record<string, string> = {
        no_company: `no Secstant account under the organisation of this sign-in${
          credentials.organizationId ? ` (${credentials.organizationId})` : ""
        }, open Secstant from your account in the Sigma Prime Portal to check which account you have`,
        invalid_client: `${serviceLabel(this.baseUrl)} does not accept sign-ins from WorkOS client ${credentials.clientId}`,
        invalid_issuer: `${serviceLabel(this.baseUrl)} does not accept the issuer of this sign-in`,
      };
      throw new SignInError(code, hints[code] ?? `${serviceLabel(this.baseUrl)} did not accept the sign-in: ${detail}`);
    }
    const flags = await this.accessFlags(credentials);
    await withCredentialsLock(() => writeCredentials(this.baseUrl, credentials, true, flags));
  }

  // Display only: a failed read keeps staff for the same user and poc for the same user and organisation.
  private async accessFlags(credentials: StoredCredentials): Promise<AccessFlags | undefined> {
    const read = await this.readAccessFlags(credentials);
    return typeof read === "string" ? undefined : read;
  }

  private async readAccessFlags(credentials: StoredCredentials): Promise<AccessFlags | string> {
    const url = `${this.baseUrl}${ME_PATH}`;
    try {
      const response = await this.deps.fetch(url, {
        headers: { Accept: "application/json", Authorization: `${BEARER_PREFIX}${credentials.accessToken}` },
        signal: AbortSignal.timeout(ACCOUNT_TIMEOUT_MS),
      });
      const body = (await response.json().catch(() => null)) as { error?: { code?: unknown } } | null;
      if (!response.ok) {
        const code = typeof body?.error?.code === "string" ? ` ${body.error.code}` : "";
        return `${serviceLabel(this.baseUrl, url)} answered HTTP ${response.status}${code}`;
      }
      return accessFlagsOf(body) ?? `${serviceLabel(this.baseUrl, url)} did not report PoC access`;
    } catch (error) {
      return `cannot reach ${serviceLabel(this.baseUrl, url)}: ${errorMessageOf(error)}`;
    }
  }
}

export class AuthRegistry {
  readonly announced = new Set<string>();
  private readonly entries = new Map<string, ServiceAuth>();
  private readonly options: SignInOptions | null;
  private readonly config: SignInConfigResolver;

  constructor(options: SignInOptions | null, config: SignInConfigResolver) {
    this.options = options;
    this.config = config;
  }

  for(baseUrl: string): ServiceAuth {
    let entry = this.entries.get(baseUrl);
    if (!entry) {
      entry = new ServiceAuth(baseUrl, this.options, this.config);
      this.entries.set(baseUrl, entry);
    }
    return entry;
  }
}
