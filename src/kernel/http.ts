type QueryValue = string | number | boolean | null | undefined | readonly string[];

export interface RequestOptions {
  beforeSend?: () => void;
  query?: Record<string, QueryValue>;
  json?: unknown;
  form?: FormData;
  headers?: Record<string, string>;
  timeoutMs?: number;
  signal?: AbortSignal;
  allowStatuses?: readonly number[];
}

export interface RequestAuth {
  readonly redirect?: "follow" | "manual";
  headers(signal?: AbortSignal): Promise<Record<string, string>>;
  refused(response: Response): boolean;
  recover(sent: Record<string, string>, signal?: AbortSignal): Promise<boolean>;
  denied?(): Error;
}

export interface TransportOptions {
  baseUrl: string;
  auth?: RequestAuth | null;
  defaultTimeoutMs?: number;
  retryBudgetMs?: number;
  retryJsonErrors?: boolean;
  fetchImplementation?: typeof fetch;
  userAgent?: string;
  describe?: (url: string) => string;
}

const RETRYABLE_STATUSES = new Set([502, 503]);
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_RETRY_BUDGET_MS = 60_000;

export class SecstantApiError extends Error {
  override name = "SecstantApiError";
  readonly status: number;
  readonly code: string | null;
  readonly body: unknown;
  readonly method: string;
  readonly path: string;
  readonly retryAt: number | null;

  get retryAfterSeconds(): number | null {
    return this.retryAt === null ? null : Math.max(0, Math.ceil((this.retryAt - Date.now()) / 1000));
  }

  constructor(options: {
    status: number;
    code: string | null;
    message: string;
    body: unknown;
    method: string;
    path: string;
    retryAt?: number | null;
    retryAfterSeconds?: number | null;
  }) {
    super(options.message);
    this.status = options.status;
    this.code = options.code;
    this.body = options.body;
    this.method = options.method;
    this.path = options.path;
    this.retryAt = options.retryAt ?? (options.retryAfterSeconds == null ? null : Date.now() + options.retryAfterSeconds * 1000);
  }
}

export class SecstantConnectionError extends Error {
  override name = "SecstantConnectionError";
  readonly url: string;

  constructor(url: string, cause: unknown, readonly method?: string, shown: string = url) {
    super(`cannot reach ${shown}: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.url = url;
    this.cause = cause;
  }
}

export function errorMessageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return host === "localhost" || host === "::1" || /^127(\.\d{1,3}){3}$/.test(host);
}

export function isSecureUrl(url: string): boolean {
  try {
    const { protocol, hostname } = new URL(url);
    return protocol === "https:" || (protocol === "http:" && isLoopbackHost(hostname));
  } catch {
    return false;
  }
}

export function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  const url = new URL(hasScheme ? trimmed : `http://${trimmed}`);
  if (!hasScheme && !isLoopbackHost(url.hostname)) url.protocol = "https:";
  url.search = "";
  url.hash = "";
  const path = url.pathname.replace(/\/+$/, "").replace(/\/api$/, "");
  return `${url.origin}${path}`;
}

export function originOf(baseUrl: string): string {
  return new URL(normalizeBaseUrl(baseUrl)).origin;
}

export function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function errorRecordOf(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== "object") return null;
  const record = body as Record<string, unknown>;
  const nested = record.error;
  return nested && typeof nested === "object" && !Array.isArray(nested) ? (nested as Record<string, unknown>) : record;
}

function errorCodeOf(body: unknown): string | null {
  const record = errorRecordOf(body);
  if (!record) return null;
  for (const key of ["error_code", "code"]) {
    if (typeof record[key] === "string" && record[key]) return record[key] as string;
  }
  return null;
}

function errorMessageOfBody(body: unknown, status: number, fallbackText: string): string {
  const record = errorRecordOf(body);
  if (record) {
    if (typeof record.error === "string" && record.error) return record.error;
    if (typeof record.message === "string" && record.message) return record.message;
  }
  const text = fallbackText.trim();
  return text ? `HTTP ${status}: ${text.slice(0, 500)}` : `HTTP ${status}`;
}

function retryAtOf(response: Response): number | null {
  const raw = response.headers.get("Retry-After")?.trim();
  if (!raw) return null;
  const at = /^\d+$/.test(raw) ? Date.now() + Number(raw) * 1000 : Date.parse(raw);
  return Number.isFinite(at) ? at : null;
}

type CredentialCheck = (
  authorization: string | null,
  get: (path: string) => Promise<Response>,
) => Promise<Response | void>;

export class HttpTransport {
  readonly baseUrl: string;
  private readonly defaultTimeoutMs: number;
  private readonly retryBudgetMs: number;
  private readonly retryJsonErrors: boolean;
  private readonly fetchImplementation: typeof fetch;
  private readonly userAgent: string;
  private readonly auth: RequestAuth | null;
  private reached = false;

  private readonly options: TransportOptions;

  constructor(options: TransportOptions, private readonly checkCredentials?: CredentialCheck) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.retryBudgetMs = options.retryBudgetMs ?? DEFAULT_RETRY_BUDGET_MS;
    this.retryJsonErrors = options.retryJsonErrors ?? true;
    this.fetchImplementation = options.fetchImplementation ?? fetch;
    this.userAgent = options.userAgent ?? "secstant-client";
    this.auth = options.auth ?? null;
    this.options = { ...options, fetchImplementation: this.fetchImplementation };
  }

  private shown(url: string): string {
    return this.options.describe?.(url) ?? url;
  }

  withCredentialCheck(check: CredentialCheck): HttpTransport {
    const scoped = new HttpTransport(this.options, check);
    scoped.reached = this.reached;
    return scoped;
  }

  url(path: string, query?: Record<string, QueryValue>): string {
    const url = new URL(`${this.baseUrl}${path.startsWith("/") ? path : `/${path}`}`);
    for (const [key, value] of Object.entries(query ?? {})) {
      if (value === undefined || value === null || value === "") continue;
      if (Array.isArray(value)) {
        if (value.length > 0) url.searchParams.set(key, value.join(","));
      } else {
        url.searchParams.set(key, String(value));
      }
    }
    return url.toString();
  }

  private headersFor(options: RequestOptions, credentials: Record<string, string>): Headers {
    const headers = new Headers(options.headers ?? {});
    if (!headers.has("User-Agent")) headers.set("User-Agent", this.userAgent);
    for (const [name, value] of Object.entries(credentials)) {
      if (!headers.has(name)) headers.set(name, value);
    }
    if (options.json !== undefined) headers.set("Content-Type", "application/json");
    return headers;
  }

  private signalFor(options: RequestOptions): AbortSignal | undefined {
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    const signals: AbortSignal[] = [];
    if (timeoutMs > 0) signals.push(AbortSignal.timeout(timeoutMs));
    if (options.signal) signals.push(options.signal);
    if (signals.length === 0) return undefined;
    return signals.length === 1 ? signals[0] : AbortSignal.any(signals);
  }

  private async fetchOnce(method: string, path: string, options: RequestOptions, credentials: Record<string, string>): Promise<Response> {
    const url = this.url(path, options.query);
    const body =
      options.form ?? (options.json !== undefined ? JSON.stringify(options.json) : undefined);
    options.beforeSend?.();
    try {
      return await this.fetchImplementation(url, {
        method,
        headers: this.headersFor(options, credentials),
        body,
        redirect: this.auth?.redirect ?? "follow",
        signal: this.signalFor(options),
      });
    } catch (error) {
      if (options.signal?.aborted) throw error;
      throw new SecstantConnectionError(url, error, method, this.shown(url));
    }
  }

  private async send(method: string, path: string, options: RequestOptions, credentials: Record<string, string>): Promise<Response> {
    const idempotent = method === "GET" || method === "HEAD";
    const started = Date.now();
    let attempt = 0;
    for (;;) {
      let response: Response | null = null;
      let failure: unknown = null;
      try {
        response = await this.fetchOnce(method, path, options, credentials);
        this.reached = true;
      } catch (error) {
        failure = error;
      }
      const temporary =
        response !== null &&
        RETRYABLE_STATUSES.has(response.status) &&
        (this.retryJsonErrors || !(response.headers.get("content-type") ?? "").includes("json"));
      const retryable = idempotent && ((this.reached && failure instanceof SecstantConnectionError) || temporary);
      const waitMs = Math.min(1000 * 2 ** attempt, 10_000);
      if (retryable && Date.now() - started + waitMs <= this.retryBudgetMs) {
        await response?.body?.cancel().catch(() => undefined);
        attempt += 1;
        await delay(waitMs, options.signal);
        continue;
      }
      if (failure) throw failure;
      return response!;
    }
  }

  async raise(method: string, path: string, response: Response): Promise<never> {
    const retryAt = retryAtOf(response);
    const text = await response.text().catch(() => "");
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text;
    }
    const location = response.status >= 300 && response.status < 400 ? response.headers.get("location") : null;
    throw new SecstantApiError({
      status: response.status,
      code: errorCodeOf(body) ?? (location ? "redirected" : null),
      message: location
        ? `${this.shown(this.baseUrl)} redirects ${method} ${path} to ${location}, use the address the service is at now`
        : errorMessageOfBody(body, response.status, typeof body === "string" ? body : ""),
      body,
      method,
      path,
      retryAt,
    });
  }

  private async checkedSend(method: string, path: string, options: RequestOptions, credentials: Record<string, string>): Promise<Response> {
    if (!this.checkCredentials) return this.send(method, path, options, credentials);
    // Freeze the outbound headers before awaiting verification, including on a 401 resend.
    const headers = Object.fromEntries(this.headersFor(options, credentials));
    const bearer = headers.authorization ?? null;
    const authHeaders: Record<string, string> = bearer === null ? {} : { Authorization: bearer };
    const refused = await this.checkCredentials(bearer, checkPath =>
      this.send("GET", checkPath, { signal: options.signal }, authHeaders));
    if (refused) return refused;
    options.signal?.throwIfAborted();
    return this.send(method, path, { ...options, headers }, {});
  }

  async request(method: string, path: string, options: RequestOptions = {}): Promise<Response> {
    const auth = this.auth;
    options.signal?.throwIfAborted();
    const credentials = auth ? await auth.headers(options.signal) : {};
    let response = await this.checkedSend(method, path, options, credentials);
    const refused = (candidate: Response) =>
      auth !== null && auth.refused(candidate) && !(options.allowStatuses ?? []).includes(candidate.status);
    if (auth && refused(response) && (await auth.recover(credentials, options.signal))) {
      await response.body?.cancel().catch(() => undefined);
      response = await this.checkedSend(method, path, options, await auth.headers(options.signal));
      if (auth.denied && refused(response)) {
        await response.body?.cancel().catch(() => undefined);
        throw auth.denied();
      }
    }
    if (!response.ok && !(options.allowStatuses ?? []).includes(response.status)) {
      await this.raise(method, path, response);
    }
    return response;
  }

  async readText(response: Response, path: string, options: RequestOptions = {}, method?: string): Promise<string> {
    try {
      return await response.text();
    } catch (error) {
      if (options.signal?.aborted) throw error;
      const url = this.url(path, options.query);
      throw new SecstantConnectionError(url, error, method, this.shown(url));
    }
  }

  async parse<T>(method: string, path: string, response: Response, options: RequestOptions = {}): Promise<T> {
    const text = await this.readText(response, path, options, method);
    if (!text) return null as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new SecstantApiError({
        status: response.status,
        code: "invalid_json",
        message: `${method} ${path} returned a non-JSON body: ${text.slice(0, 200)}`,
        body: text,
        method,
        path,
      });
    }
  }

  async json<T>(method: string, path: string, options: RequestOptions = {}): Promise<T> {
    const response = await this.request(method, path, options);
    return this.parse<T>(method, path, response, options);
  }

  get<T>(path: string, options: RequestOptions = {}): Promise<T> {
    return this.json<T>("GET", path, options);
  }

  post<T>(path: string, json?: unknown, options: RequestOptions = {}): Promise<T> {
    return this.json<T>("POST", path, { ...options, json: json ?? {} });
  }

  put<T>(path: string, json: unknown, options: RequestOptions = {}): Promise<T> {
    return this.json<T>("PUT", path, { ...options, json });
  }

  patch<T>(path: string, json: unknown, options: RequestOptions = {}): Promise<T> {
    return this.json<T>("PATCH", path, { ...options, json });
  }
}
