import { BaseContext, type Channel, type CommandInput } from "../kernel/framework";
import { HttpTransport, isSecureUrl, normalizeBaseUrl, type TransportOptions } from "../kernel/http";
import { ServiceClient } from "./api";
import { createInterface } from "node:readline/promises";
import { AuthRegistry, PRODUCTION_SERVICE_URL, ServiceAuth, serviceLabel, workosApiUrl, type AccountChoice, type SignInConfig, type SignInOptions, type SignInPrompt } from "./auth";
import { SignInError, lastOrganization, setKeychainNotice, storedService, type StoredSignIn } from "./credentials";

interface NamedService {
  name: string;
  baseUrl: string;
  webUrl: string;
  clientId: string;
}

type ServiceSource = "flag" | "env" | "login" | "default";

interface ResolvedService {
  baseUrl: string;
  name: string | null;
  source: ServiceSource;
}

interface ServiceContextOptions {
  auths?: AuthRegistry;
  channel?: Channel;
}

const SERVICES: readonly NamedService[] = [
  { name: "production", baseUrl: PRODUCTION_SERVICE_URL, webUrl: "https://secstant.sigmaprime.io", clientId: "client_01M261WKCCW7TTV89FSQSTSXTW" },
  { name: "staging", baseUrl: "https://portal-api.sigpstant.club", webUrl: "https://portal.sigpstant.club", clientId: "client_01M261TWVMEP8Q0ANCPC69MJDC" },
];
const DEFAULT_SERVICE_NAME = "production";

const SERVICE_NAME = /^[a-z][a-z0-9_-]*$/i;

function namedService(baseUrl: string): NamedService | null {
  return SERVICES.find((service) => normalizeBaseUrl(service.baseUrl) === baseUrl) ?? null;
}

export function serviceArguments(baseUrl: string): string[] {
  const name = namedService(baseUrl)?.name;
  if (name === DEFAULT_SERVICE_NAME) return [];
  return ["--service", name ?? baseUrl];
}

function configuredWebUrl(): string | null {
  const configured = process.env.SECSTANT_WEB_URL?.trim();
  if (!configured) return null;
  try {
    const webUrl = normalizeBaseUrl(configured);
    return isSecureUrl(webUrl) ? webUrl : null;
  } catch {
    return null;
  }
}

export function scanUrl(baseUrl: string, scanId: string): string | null {
  const webUrl = namedService(normalizeBaseUrl(baseUrl))?.webUrl ?? configuredWebUrl();
  return webUrl && `${webUrl}/scans/${encodeURIComponent(scanId)}`;
}

function serviceAddress(value: string): string {
  const wanted = value.trim();
  const named = SERVICES.find((service) => service.name === wanted.toLowerCase());
  if (named) return normalizeBaseUrl(named.baseUrl);
  if (SERVICE_NAME.test(wanted) && wanted.toLowerCase() !== "localhost") {
    throw new SignInError(
      "unknown_service",
      `no Secstant service named ${wanted}, use one of: ${SERVICES.map((service) => service.name).join(", ")}, or a URL`,
    );
  }
  let baseUrl: string;
  try {
    baseUrl = normalizeBaseUrl(wanted);
  } catch {
    throw new SignInError("unknown_service", `${wanted} is neither a Secstant service name nor a URL`);
  }
  if (!isSecureUrl(baseUrl)) {
    throw new SignInError("insecure_service", `${baseUrl} is neither HTTPS nor a loopback address`);
  }
  return baseUrl;
}

function resolveService(option: string | undefined): ResolvedService {
  const candidates: [string | null | undefined, ServiceSource][] = [
    [option, "flag"],
    [process.env.SECSTANT_SERVICE, "env"],
    [storedService(), "login"],
    [DEFAULT_SERVICE_NAME, "default"],
  ];
  const [value, source] = candidates.find(([candidate]) => Boolean(candidate?.trim())) ?? candidates[candidates.length - 1];
  const baseUrl = serviceAddress(value ?? DEFAULT_SERVICE_NAME);
  return { baseUrl, name: namedService(baseUrl)?.name ?? null, source };
}

export function serviceUrlFor(option: string | undefined): string {
  return resolveService(option).baseUrl;
}

export function signInConfigFrom(
  clientIdOption: string | undefined,
  accountOption?: string,
): (baseUrl: string, stored: StoredSignIn | null) => SignInConfig {
  return (baseUrl, stored) => {
    const clientId =
      clientIdOption?.trim() ||
      process.env.SECSTANT_WORKOS_CLIENT_ID?.trim() ||
      stored?.clientId ||
      namedService(normalizeBaseUrl(baseUrl))?.clientId;
    if (!clientId) {
      throw new SignInError(
        "client_id_missing",
        `no WorkOS client ID known for ${baseUrl}, set SECSTANT_WORKOS_CLIENT_ID or run: secstant login --client-id <id>`,
      );
    }
    const configured = process.env.SECSTANT_WORKOS_API_URL?.trim() || stored?.apiUrl;
    const apiUrl = workosApiUrl(baseUrl, configured).replace(/\/+$/, "");
    const account = accountOption?.trim() || process.env.SECSTANT_ACCOUNT?.trim() || null;
    return { clientId, apiUrl, organizationId: lastOrganization(baseUrl), account };
  };
}

export function signInLines(prompt: SignInPrompt): string[] {
  return [
    `Sign in to ${serviceLabel(prompt.service)} to continue.`,
    prompt.browserOpened ? `  Browser opened: ${prompt.url}` : `  Open: ${prompt.url}`,
    `  Code: ${prompt.userCode}`,
  ];
}

// Lists the accounts on the terminal and reads the person's choice: a number from the list or a name.
async function chooseAccount(accounts: AccountChoice[], preselected: string | null): Promise<string | null> {
  const terminal = createInterface({ input: process.stdin, output: process.stderr });
  const offered = accounts.find((account) => account.id === preselected) ?? null;
  try {
    process.stderr.write(`This sign-in has ${accounts.length} Secstant accounts:\n${accounts.map((account, index) => `  ${index + 1}. ${account.name}`).join("\n")}\n`);
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const answer = (await terminal.question(`Account [1-${accounts.length}]${offered ? ` (Enter for ${offered.name})` : ""}: `)).trim();
      if (!answer && offered) return offered.id;
      const numbered = /^\d+$/.test(answer) ? accounts[Number(answer) - 1] : undefined;
      const named = accounts.filter((account) => account.name.toLowerCase() === answer.toLowerCase());
      const chosen = numbered ?? (named.length === 1 ? named[0] : undefined);
      if (chosen) return chosen.id;
    }
    return null;
  } catch {
    return null;
  } finally {
    terminal.close();
  }
}

export class ServiceContext extends BaseContext {
  private readonly serviceOption: string | undefined;
  private readonly auths: AuthRegistry;
  private cachedService: ServiceClient | null = null;

  constructor(input: CommandInput, options: ServiceContextOptions = {}) {
    super(input, options.channel);
    this.serviceOption = input.string("service");
    setKeychainNotice((text) => this.info(text));
    this.auths =
      options.auths ??
      new AuthRegistry(process.stderr.isTTY ? this.terminalSignIn() : null, signInConfigFrom(input.string("client-id"), input.string("account")));
  }

  terminalSignIn(overrides: Partial<SignInOptions> = {}): SignInOptions {
    return {
      waitMs: null,
      openBrowser: true,
      announce: (prompt) => {
        this.info(signInLines(prompt).join("\n"));
        this.status.busy("Waiting for the sign-in in the browser...");
      },
      completed: (user, account) => this.info(`Signed in as ${user.email ?? user.id}${account ? `, account ${account}` : ""}.`),
      ...(process.stdin.isTTY && process.stderr.isTTY
        ? {
            choose: (accounts: AccountChoice[], preselected: string | null) => {
              this.status.clear();
              return chooseAccount(accounts, preselected);
            },
          }
        : {}),
      ...overrides,
    };
  }

  resolveService(): ResolvedService {
    const resolved = resolveService(this.serviceOption);
    if (resolved.name !== DEFAULT_SERVICE_NAME && !this.auths.announced.has(resolved.baseUrl)) {
      this.auths.announced.add(resolved.baseUrl);
      this.info(resolved.name ? `Using service ${resolved.name} (${resolved.baseUrl})` : `Using service ${resolved.baseUrl}`);
    }
    return resolved;
  }

  serviceAuth(baseUrl: string = this.resolveService().baseUrl): ServiceAuth {
    return this.auths.for(baseUrl);
  }

  storedSignInOnly(): { auth: ServiceAuth; client: ServiceClient } {
    const { baseUrl } = this.resolveService();
    const auth = new ServiceAuth(baseUrl, null, signInConfigFrom(undefined));
    return { auth, client: this.client(baseUrl, auth, { retryBudgetMs: 0 }) };
  }

  private client(baseUrl: string, auth: ServiceAuth, options: Pick<TransportOptions, "retryBudgetMs" | "retryJsonErrors">): ServiceClient {
    return new ServiceClient(new HttpTransport({ baseUrl, userAgent: this.userAgent, auth, describe: (url) => serviceLabel(baseUrl, url), ...options }));
  }

  async service(): Promise<ServiceClient> {
    if (!this.cachedService) {
      const { baseUrl } = this.resolveService();
      this.cachedService = this.client(baseUrl, this.auths.for(baseUrl), { retryJsonErrors: false });
    }
    return this.cachedService;
  }
}
