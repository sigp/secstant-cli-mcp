import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { registerErrorMapper } from "../kernel/errors";
import { delay, errorMessageOf } from "../kernel/http";

interface SecretsApi {
  get(options: { service: string; name: string }): Promise<string | null>;
  set(options: { service: string; name: string; value: string; persist?: "local" | "enterprise" }): Promise<void>;
  delete(options: { service: string; name: string }): Promise<boolean>;
}

export interface SignedInUser {
  id: string;
  email: string | null;
  name: string | null;
}

type TokenLocation = "file" | "keychain";

export interface StoredSignIn {
  clientId: string;
  apiUrl: string;
  organizationId: string | null;
  user: SignedInUser;
  tokens: TokenLocation;
  staff: boolean;
  poc?: boolean;
}

export interface AccessFlags {
  staff: boolean;
  poc?: boolean;
}

export interface StoredCredentials {
  clientId: string;
  apiUrl: string;
  accessToken: string;
  refreshToken: string;
  organizationId: string | null;
  user: SignedInUser;
}

interface CredentialsFile {
  version: 2;
  service: string | null;
  servers: Record<string, unknown>;
}

type TokenKind = "access-token" | "refresh-token";

const KEYCHAIN_SERVICE = "secstant";
export const keychainTiming = {
  promptMs: 90_000,
  noticeMs: 2_000,
  platform: process.platform as string,
};
// The longest holder is a token refresh that retries its save. It makes 1 probe, 2 reads, 3 rounds of 2 writes and 2 deletes.
export const LOCK_HOLDER_KEYCHAIN_CALLS = 11;
const LOCK_HOLDER_REQUESTS_MS = 30_000;
const LOCK_WAIT_MARGIN_MS = 60_000;
export const lockTiming = {
  staleMs: 60_000,
  heartbeatMs: 15_000,
  waitMs: LOCK_HOLDER_KEYCHAIN_CALLS * keychainTiming.promptMs + LOCK_HOLDER_REQUESTS_MS + LOCK_WAIT_MARGIN_MS,
};
const FILE_STORE_HINT = "set SECSTANT_CREDENTIALS_STORE=file and then run: secstant login";
const PROBE_NAME = "availability-check";

interface NoticeScope {
  shown: boolean;
}

const noticeScopes = new AsyncLocalStorage<NoticeScope>();
const processNotice: NoticeScope = { shown: false };
let keychainNotice: (text: string) => void = (text) => process.stderr.write(`${text}\n`);

let availability: Promise<boolean> | null = null;
let unavailableReason: string | null = null;

interface OpenCall {
  read: string | null;
  work: Promise<unknown>;
}

let openCall: OpenCall | null = null;
let lastTurn: Promise<unknown> = Promise.resolve();
const sharedReads = new Map<string, Promise<string | null>>();

const LOCK_RETRY_MS = 100;
const FILE_RETRY_MS = 50;
const FILE_ATTEMPTS = 10;

export class SignInError extends Error {
  override name = "SignInError";
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

class KeychainExpired extends Error {
  override name = "KeychainExpired";
}

registerErrorMapper((error) => (error instanceof SignInError ? { status: null, code: error.code, message: error.message } : null));

function keychainDisabledByEnv(): boolean {
  return process.env.SECSTANT_CREDENTIALS_STORE?.trim().toLowerCase() === "file";
}

function secretsApi(): SecretsApi | null {
  if (keychainDisabledByEnv()) return null;
  const candidate = (Bun as unknown as { secrets?: Partial<SecretsApi> }).secrets;
  return candidate &&
    typeof candidate.get === "function" &&
    typeof candidate.set === "function" &&
    typeof candidate.delete === "function"
    ? (candidate as SecretsApi)
    : null;
}

export function setKeychainNotice(notice: (text: string) => void): void {
  keychainNotice = notice;
}

export function withOwnKeychainNotice<T>(work: () => Promise<T>): Promise<T> {
  return noticeScopes.run({ shown: false }, work);
}

function keychainNoticeText(): string {
  if (keychainTiming.platform === "darwin") {
    return "Waiting for the macOS keychain. If a keychain prompt is open, enter your login password and choose Always Allow.";
  }
  if (keychainTiming.platform === "win32") return "Waiting for the Windows credential store. If a Windows prompt is open, answer it.";
  return `Waiting for the system keyring. If a keyring prompt is open, unlock the keyring. On a machine with no desktop session, ${FILE_STORE_HINT}`;
}

function keychainExpiry(): string {
  const within = `within ${Math.round(keychainTiming.promptMs / 1000)} seconds`;
  if (keychainTiming.platform === "darwin") {
    return `the macOS keychain did not answer ${within}, try again, and if a keychain prompt is open, enter your login password and choose Always Allow`;
  }
  if (keychainTiming.platform === "win32") {
    return `the Windows credential store did not answer ${within}, try again, and if a Windows prompt is open, answer it`;
  }
  return `the system keyring did not answer ${within}, try again, and if a keyring prompt is open, unlock the keyring, or on a machine with no desktop session, ${FILE_STORE_HINT}`;
}

function noticed<T>(answer: Promise<T>): Promise<T> {
  const scope = noticeScopes.getStore() ?? processNotice;
  const timer = setTimeout(() => {
    if (scope.shown) return;
    scope.shown = true;
    keychainNotice(keychainNoticeText());
  }, keychainTiming.noticeMs);
  return answer.finally(() => clearTimeout(timer));
}

// A call that expired can still have its dialog open. The next call waits for it, and a repeated read joins it.
async function startCall<T>(read: string | null, start: () => Promise<T>, expired: () => boolean): Promise<T> {
  if (openCall && read !== null && openCall.read === read) return openCall.work as Promise<T>;
  await openCall?.work.catch(() => undefined);
  if (expired()) throw new KeychainExpired(keychainExpiry());
  const call = { read, work: start() };
  openCall = call;
  const close = () => {
    if (openCall === call) openCall = null;
  };
  call.work.then(close, close);
  return call.work;
}

function bounded<T>(read: string | null, start: () => Promise<T>): Promise<T> {
  let expired = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expiry = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      expired = true;
      reject(new KeychainExpired(keychainExpiry()));
    }, keychainTiming.promptMs);
  });
  return Promise.race([startCall(read, start, () => expired), expiry]).finally(() => clearTimeout(timer));
}

function inTurn<T>(read: string | null, start: () => Promise<T>): Promise<T> {
  const turn = lastTurn.then(() => bounded(read, start));
  lastTurn = turn.catch(() => undefined);
  return turn;
}

function required(): SecretsApi {
  const secrets = secretsApi();
  if (!secrets) throw new Error("the OS keychain is not available");
  return secrets;
}

function keychainGet(name: string): Promise<string | null> {
  let read = sharedReads.get(name);
  if (!read) {
    const started = inTurn(name, async () => required().get({ service: KEYCHAIN_SERVICE, name }));
    const settled = () => {
      if (sharedReads.get(name) === started) sharedReads.delete(name);
    };
    started.then(settled, settled);
    sharedReads.set(name, started);
    read = started;
  }
  return noticed(read);
}

async function keychainSet(name: string, value: string): Promise<void> {
  sharedReads.delete(name);
  await noticed(inTurn(null, async () => required().set({ service: KEYCHAIN_SERVICE, name, value, persist: "local" })));
}

async function keychainDelete(name: string): Promise<void> {
  sharedReads.delete(name);
  await noticed(inTurn(null, async () => required().delete({ service: KEYCHAIN_SERVICE, name })));
}

async function probe(): Promise<boolean> {
  if (!secretsApi()) return false;
  try {
    await keychainGet(PROBE_NAME);
    return true;
  } catch (error) {
    if (error instanceof KeychainExpired) throw error;
    unavailableReason = errorMessageOf(error);
    return false;
  }
}

function keychainUsable(): Promise<boolean> {
  availability ??= probe().catch((error) => {
    availability = null;
    throw error;
  });
  return noticed(availability);
}

function disableKeychain(): void {
  availability = Promise.resolve(false);
}

function defaultConfigDir(): string {
  return join(homedir(), ".config", "secstant");
}

export function configDir(): string {
  const override = process.env.XDG_CONFIG_HOME?.trim();
  return override ? join(override, "secstant") : defaultConfigDir();
}

export function credentialsPath(): string {
  return join(configDir(), "credentials.json");
}

function text(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function codeOf(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | null)?.code;
}

function signInOf(value: unknown): StoredSignIn | null {
  if (!value || typeof value !== "object") return null;
  const { clientId, apiUrl, organizationId, user, tokens, accessToken, refreshToken, staff, poc } = value as Record<string, unknown>;
  if (!text(clientId) || !text(apiUrl) || !user || typeof user !== "object") return null;
  if (organizationId !== null && !text(organizationId)) return null;
  const { id, email, name } = user as Record<string, unknown>;
  if (!text(id)) return null;
  if (tokens !== "keychain" && !(text(accessToken) && text(refreshToken))) return null;
  return {
    clientId,
    apiUrl,
    organizationId,
    user: { id, email: text(email) ? email : null, name: text(name) ? name : null },
    tokens: tokens === "keychain" ? "keychain" : "file",
    staff: staff === true,
    ...(typeof poc === "boolean" ? { poc } : {}),
  };
}

export function accessFlagsOf(body: unknown): AccessFlags | undefined {
  const { staff, poc } = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  if (typeof staff !== "boolean") return undefined;
  return typeof poc === "boolean" ? { staff, poc } : { staff };
}

export function pocAccess(signIn: StoredSignIn | null): boolean {
  return signIn ? (signIn.poc ?? signIn.staff) : false;
}

function withFlags(entry: Record<string, unknown>, flags: AccessFlags): Record<string, unknown> {
  const { staff: _staff, poc: _poc, ...rest } = entry;
  return { ...rest, ...(flags.staff ? { staff: true } : {}), ...(flags.poc === undefined ? {} : { poc: flags.poc }) };
}

function parseFile(raw: string | null): CredentialsFile {
  let parsed: unknown = null;
  try {
    parsed = raw ? JSON.parse(raw) : null;
  } catch {
    parsed = null;
  }
  const { servers, service } = (parsed && typeof parsed === "object" ? parsed : {}) as { servers?: unknown; service?: unknown };
  const kept: Record<string, unknown> = servers && typeof servers === "object" && !Array.isArray(servers) ? { ...servers } : {};
  return { version: 2, service: text(service) && signInOf(kept[service]) ? service : null, servers: kept };
}

function readFile(): CredentialsFile {
  const path = credentialsPath();
  try {
    return parseFile(readFileSync(path, "utf-8"));
  } catch (error) {
    if (codeOf(error) === "ENOENT") return parseFile(null);
    throw new SignInError("credentials_unreadable", `cannot read the stored sign-in in ${path}: ${errorMessageOf(error)}`);
  }
}

async function readFileForUpdate(): Promise<CredentialsFile> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return parseFile(readFileSync(credentialsPath(), "utf-8"));
    } catch (error) {
      if (codeOf(error) === "ENOENT") return parseFile(null);
      if (attempt >= FILE_ATTEMPTS) throw error;
      await delay(FILE_RETRY_MS);
    }
  }
}

function restrict(path: string): void {
  try {
    chmodSync(path, 0o600);
  } catch {
    return;
  }
}

async function saveFile(file: CredentialsFile): Promise<void> {
  const path = credentialsPath();
  const partial = `${path}.${process.pid}.tmp`;
  writeFileSync(partial, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600 });
  restrict(partial);
  try {
    renameSync(partial, path);
  } catch (error) {
    removeQuietly(partial);
    throw error;
  }
}

function keychainName(baseUrl: string, kind: TokenKind): string {
  const dir = configDir();
  return dir === defaultConfigDir() ? `${kind} ${baseUrl}` : `${kind} ${baseUrl} (${dir})`;
}

async function storeInKeychain(baseUrl: string, credentials: StoredCredentials): Promise<"stored" | "failed" | "unavailable"> {
  if (!(await keychainUsable().catch(() => false))) return "unavailable";
  try {
    await keychainSet(keychainName(baseUrl, "refresh-token"), credentials.refreshToken);
    await keychainSet(keychainName(baseUrl, "access-token"), credentials.accessToken);
    return "stored";
  } catch (error) {
    if (!(error instanceof KeychainExpired)) disableKeychain();
    return "failed";
  }
}

async function dropFromKeychain(baseUrl: string): Promise<boolean> {
  const results = await Promise.allSettled([
    keychainDelete(keychainName(baseUrl, "access-token")),
    keychainDelete(keychainName(baseUrl, "refresh-token")),
  ]);
  return results.every((result) => result.status === "fulfilled");
}

function removeQuietly(path: string): void {
  try {
    rmSync(path, { force: true });
  } catch {
    return;
  }
}

export function storedServices(): string[] {
  const { servers } = readFile();
  return Object.keys(servers).filter((baseUrl) => signInOf(servers[baseUrl]) !== null);
}

export function storedService(): string | null {
  return readFile().service;
}

export function readSignIn(baseUrl: string): StoredSignIn | null {
  return signInOf(readFile().servers[baseUrl]);
}

export function lastOrganization(baseUrl: string): string | null {
  const entry = readFile().servers[baseUrl] as { organizationId?: unknown } | undefined;
  return text(entry?.organizationId) ? entry.organizationId : null;
}

export async function readCredentials(baseUrl: string): Promise<StoredCredentials | null> {
  const entry = readFile().servers[baseUrl];
  const signIn = signInOf(entry);
  if (!signIn) return null;
  const { tokens, staff: _staff, poc: _poc, ...profile } = signIn;
  if (tokens === "file") {
    const inline = entry as { accessToken: string; refreshToken: string };
    return { ...profile, accessToken: inline.accessToken, refreshToken: inline.refreshToken };
  }
  let accessToken: string | null;
  let refreshToken: string | null;
  try {
    if (!(await keychainUsable())) {
      throw new SignInError(
        "keychain_unavailable",
        keychainDisabledByEnv()
          ? "the sign-in is kept in the OS keychain, which SECSTANT_CREDENTIALS_STORE=file turns off, unset it or run: secstant login"
          : `the sign-in is kept in the OS keychain, which cannot be used here${unavailableReason ? ` (${unavailableReason})` : ""}, run: secstant login`,
      );
    }
    accessToken = await keychainGet(keychainName(baseUrl, "access-token"));
    refreshToken = await keychainGet(keychainName(baseUrl, "refresh-token"));
  } catch (error) {
    if (error instanceof SignInError) throw error;
    throw new SignInError("keychain_unavailable", `reading the sign-in from the OS keychain failed: ${errorMessageOf(error)}`);
  }
  return accessToken && refreshToken ? { ...profile, accessToken, refreshToken } : null;
}

async function update(change: (file: CredentialsFile) => Promise<void> | void): Promise<void> {
  const path = credentialsPath();
  try {
    mkdirSync(configDir(), { recursive: true, mode: 0o700 });
    const file = await readFileForUpdate();
    await change(file);
    await saveFile(file);
  } catch (error) {
    if (error instanceof SignInError) throw error;
    throw new SignInError("credentials_not_saved", `cannot update ${path}: ${errorMessageOf(error)}`);
  }
}

export async function writeCredentials(baseUrl: string, credentials: StoredCredentials, current = false, read?: AccessFlags): Promise<void> {
  let leftover = false;
  await update(async (file) => {
    const previous = signInOf(file.servers[baseUrl]);
    const { clientId, apiUrl, organizationId, accessToken, refreshToken } = credentials;
    const user: SignedInUser = { id: credentials.user.id, email: credentials.user.email, name: credentials.user.name };
    const keychain = await storeInKeychain(baseUrl, credentials);
    const sameUser = previous?.user.id === user.id;
    const flags = read ?? {
      staff: sameUser && previous.staff,
      poc: sameUser && previous.organizationId === organizationId ? previous.poc : undefined,
    };
    file.servers[baseUrl] = withFlags(
      keychain === "stored"
        ? { clientId, apiUrl, organizationId, user, tokens: "keychain" }
        : { clientId, apiUrl, organizationId, user, tokens: "file", accessToken, refreshToken },
      flags,
    );
    if (current || !file.service) file.service = baseUrl;
    leftover = keychain === "failed" || (keychain === "unavailable" && previous?.tokens === "keychain");
  });
  if (leftover) await dropFromKeychain(baseUrl);
}

export async function writeAccessFlags(baseUrl: string, signedIn: Pick<StoredSignIn, "user" | "organizationId">, flags: AccessFlags): Promise<boolean> {
  let written = false;
  await withCredentialsLock(() =>
    update((file) => {
      const entry = file.servers[baseUrl];
      const current = signInOf(entry);
      if (current?.user.id !== signedIn.user.id || current.organizationId !== signedIn.organizationId) return;
      file.servers[baseUrl] = withFlags(entry as Record<string, unknown>, flags);
      written = true;
    }),
  );
  return written;
}

export async function removeCredentials(baseUrl: string, forgetOrganization = false): Promise<boolean> {
  if (!(baseUrl in readFile().servers)) return true;
  let inKeychain = false;
  await update((file) => {
    const entry = file.servers[baseUrl] as { organizationId?: unknown } | undefined;
    inKeychain = signInOf(entry)?.tokens === "keychain";
    if (!forgetOrganization && text(entry?.organizationId)) file.servers[baseUrl] = { organizationId: entry.organizationId };
    else delete file.servers[baseUrl];
    if (file.service === baseUrl) {
      file.service = Object.keys(file.servers).find((other) => signInOf(file.servers[other]) !== null) ?? null;
    }
  });
  return inKeychain ? dropFromKeychain(baseUrl) : true;
}

function lockAge(lock: string): number {
  try {
    return Date.now() - statSync(lock).mtimeMs;
  } catch {
    return 0;
  }
}

function holdsLock(lock: string, owner: string): boolean {
  try {
    return readFileSync(lock, "utf-8") === owner;
  } catch {
    return false;
  }
}

export async function withCredentialsLock<T>(work: () => Promise<T>): Promise<T> {
  mkdirSync(configDir(), { recursive: true, mode: 0o700 });
  const lock = `${credentialsPath()}.lock`;
  const owner = `${process.pid}.${randomUUID()}`;
  const started = Date.now();
  for (;;) {
    try {
      writeFileSync(lock, owner, { flag: "wx", mode: 0o600 });
      break;
    } catch (error) {
      if (codeOf(error) !== "EEXIST") throw error;
      if (Date.now() - started > lockTiming.waitMs) {
        throw new SignInError("credentials_locked", `${lock} stayed locked, remove it when no other secstant command is running`);
      }
    }
    if (lockAge(lock) > lockTiming.staleMs) removeQuietly(lock);
    await delay(LOCK_RETRY_MS);
  }
  const heartbeat = setInterval(() => {
    if (!holdsLock(lock, owner)) return;
    try {
      const now = new Date();
      utimesSync(lock, now, now);
    } catch {
      return;
    }
  }, lockTiming.heartbeatMs);
  heartbeat.unref?.();
  try {
    return await work();
  } finally {
    clearInterval(heartbeat);
    if (holdsLock(lock, owner)) removeQuietly(lock);
  }
}
