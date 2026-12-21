import { execFile } from "node:child_process";

export type TokenSource = "env" | "gh";

export interface ReviewToken {
  token: string;
  source: TokenSource;
}

export type GhRunner = () => Promise<string | null>;

const REVIEW_ENV = "SECSTANT_REVIEW_GITHUB_TOKEN";
const GH_TIMEOUT_MS = 5000;
const NEW_TOKEN_PAGE = "https://github.com/settings/personal-access-tokens/new";

const runGh: GhRunner = () =>
  new Promise((resolve) => {
    try {
      execFile("gh", ["auth", "token", "--hostname", "github.com"], { timeout: GH_TIMEOUT_MS, windowsHide: true, maxBuffer: 64 * 1024 }, (error, stdout) => {
        resolve(error ? null : String(stdout).trim() || null);
      });
    } catch {
      resolve(null);
    }
  });

let runner: GhRunner = runGh;
let ghResult: Promise<string | null> | null = null;

export function setGhRunner(next: GhRunner | null): void {
  runner = next ?? runGh;
  ghResult = null;
}

export async function resolveReviewToken(): Promise<ReviewToken | undefined> {
  const fromEnv = process.env[REVIEW_ENV]?.trim();
  if (fromEnv) return { token: fromEnv, source: "env" };
  ghResult ??= runner().catch(() => null);
  const token = await ghResult;
  return token ? { token, source: "gh" } : undefined;
}

export function refusedMessage(source: TokenSource): string {
  return source === "env" ? `GitHub refused ${REVIEW_ENV}, set a valid token or unset it to use the gh login` : "GitHub refused the token from gh auth token, run gh auth login again or set SECSTANT_REVIEW_GITHUB_TOKEN";
}

export interface TokenLink {
  name: string;
  description: string;
  owner: string;
  permissions: Record<string, "read" | "write">;
  expiresIn?: number;
}

export function tokenLink(link: TokenLink): string {
  const params = new URLSearchParams({
    name: link.name.slice(0, 40),
    description: link.description,
    target_name: link.owner,
    expires_in: String(link.expiresIn ?? 30),
  });
  for (const [permission, access] of Object.entries(link.permissions)) params.set(permission, access);
  return `${NEW_TOKEN_PAGE}?${params.toString()}`;
}

export function reviewTokenLink(repository: string): string {
  return tokenLink({
    name: "Secstant review repository",
    description: `Read and post issues and comments in ${repository} for Secstant PoC runs`,
    owner: repository.split("/")[0],
    permissions: { issues: "write" },
  });
}

export function targetTokenLink(owner: string, name: string): string {
  return tokenLink({
    name: "Secstant private target",
    description: `Read ${owner}/${name} so Secstant can clone it for PoC runs`,
    owner,
    permissions: { contents: "read" },
  });
}

export function reviewTokenMissingMessage(repository: string | null): string {
  return `no review token found, run gh auth login, or set SECSTANT_REVIEW_GITHUB_TOKEN to a token that can write issues and comments in the review repository. Create one at ${repository ? reviewTokenLink(repository) : `${NEW_TOKEN_PAGE} with Issues set to read and write`} and select the review repository on that page`;
}

export function targetAccessHint(owner: string, name: string): string {
  return `Create a fine-grained token with contents read at ${targetTokenLink(owner, name)}, select only ${owner}/${name} on that page, then set SECSTANT_GITHUB_TOKEN in the MCP server's environment and restart it, or pass --token on the command line`;
}
