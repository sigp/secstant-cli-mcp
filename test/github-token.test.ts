import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { ToolError } from "../src/kernel/errors";
import { jobFailureSentence, withFailureAction, withTargetAccessHint } from "../src/service/api";
import { checkBaseIsAncestor, parseRepository, readAdvertisement } from "../src/service/github";
import {
  classicTokenLink,
  ghRunnerWith,
  refusedMessage,
  repositoryNamesOf,
  resolveReviewToken,
  reviewTokenLink,
  reviewTokenMissingMessage,
  setGhRunner,
  setSurface,
  targetAccessHint,
  targetTokenLink,
  tokenLink,
  type GhExec,
  type GhOutcome,
} from "../src/service/github-token";
import { githubPages } from "../src/service/poc-sources";
import { checkTargets } from "../src/service/poc";

const previous = process.env.SECSTANT_REVIEW_GITHUB_TOKEN;
const A = "https://api.github.com";

beforeEach(() => {
  delete process.env.SECSTANT_REVIEW_GITHUB_TOKEN;
  setSurface("cli");
});

afterEach(() => {
  setGhRunner(null);
  setSurface("cli");
  if (previous === undefined) delete process.env.SECSTANT_REVIEW_GITHUB_TOKEN;
  else process.env.SECSTANT_REVIEW_GITHUB_TOKEN = previous;
});

const token = (value: string): GhOutcome => ({ kind: "token", token: value });

describe("review token resolution", () => {
  test("the environment variable wins and gh is not run", async () => {
    process.env.SECSTANT_REVIEW_GITHUB_TOKEN = "  env-token  ";
    let calls = 0;
    setGhRunner(async () => {
      calls += 1;
      return token("gh_token");
    });
    expect(await resolveReviewToken()).toEqual({ token: "env-token", source: "env" });
    expect(calls).toBe(0);
  });

  test("an empty environment variable falls back to gh", async () => {
    process.env.SECSTANT_REVIEW_GITHUB_TOKEN = "   ";
    setGhRunner(async () => token("gh_token"));
    expect(await resolveReviewToken()).toEqual({ token: "gh_token", source: "gh" });
  });

  test("a gh token is cached for the process", async () => {
    let calls = 0;
    setGhRunner(async () => {
      calls += 1;
      return token("gh_token");
    });
    await resolveReviewToken();
    await resolveReviewToken();
    expect(calls).toBe(1);
  });

  test("a missing result is not cached, so a later login is read without a restart", async () => {
    const outcomes: GhOutcome[] = [{ kind: "not_logged_in" }, token("gh_late")];
    setGhRunner(async () => outcomes.shift()!);
    expect(await resolveReviewToken()).toBeUndefined();
    expect(await resolveReviewToken()).toEqual({ token: "gh_late", source: "gh" });
  });

  test("a throwing runner gives no token", async () => {
    setGhRunner(async () => {
      throw new Error("boom");
    });
    expect(await resolveReviewToken()).toBeUndefined();
  });
});

describe("the gh process runner", () => {
  const fake = (results: Record<string, { missing: boolean; stdout: string | null }>, seen: string[] = []): GhExec => async (file) => {
    seen.push(file);
    return results[file] ?? { missing: true, stdout: null };
  };

  test("a token is one line of token characters", async () => {
    expect(await ghRunnerWith(fake({ gh: { missing: false, stdout: "gho_abc123\n" } }))()).toEqual(token("gho_abc123"));
  });

  test("anything else is not a token", async () => {
    for (const stdout of ["", "  \n", "two\nlines", "has space", "Bearer x", "tok;en"]) {
      expect(await ghRunnerWith(fake({ gh: { missing: false, stdout } }))()).toEqual({ kind: "not_logged_in" });
    }
    expect(await ghRunnerWith(fake({ gh: { missing: false, stdout: null } }))()).toEqual({ kind: "not_logged_in" });
  });

  test("a gh off PATH is looked for in the usual install folders in order", async () => {
    const seen: string[] = [];
    const outcome = await ghRunnerWith(fake({ "/usr/local/bin/gh": { missing: false, stdout: "gho_x" } }, seen))();
    expect(outcome).toEqual(token("gho_x"));
    expect(seen).toEqual(["gh", "/opt/homebrew/bin/gh", "/usr/local/bin/gh"]);
  });

  test("no gh anywhere is missing, which differs from not logged in", async () => {
    expect(await ghRunnerWith(fake({}))()).toEqual({ kind: "missing" });
    setGhRunner(async () => ({ kind: "missing" }));
    await resolveReviewToken();
    expect(reviewTokenMissingMessage("sigp/review")).toContain("install the GitHub CLI and run gh auth login");
    setGhRunner(async () => ({ kind: "not_logged_in" }));
    await resolveReviewToken();
    expect(reviewTokenMissingMessage("sigp/review")).not.toContain("install the GitHub CLI");
  });
});

function pageFetch(handler: (authorization: string | null, url: string) => Response): { fetch: typeof fetch; calls: (string | null)[] } {
  const calls: (string | null)[] = [];
  const stub = (async (input: string | URL | Request, init?: RequestInit) => {
    const authorization = new Headers(init?.headers).get("authorization");
    calls.push(authorization);
    return handler(authorization, String(input));
  }) as typeof fetch;
  return { fetch: stub, calls };
}

describe("a stale gh token", () => {
  test("a 401 clears the cache and the read is retried once without a token", async () => {
    let runs = 0;
    setGhRunner(async () => {
      runs += 1;
      return token("gho_stale");
    });
    const { fetch, calls } = pageFetch((authorization) => (authorization ? new Response("", { status: 401 }) : Response.json([{ name: "a" }])));
    const items = await githubPages<{ name: string }>(`${A}/repos/o/r/labels`, "the labels", "o/r", fetch);
    expect(items).toEqual([{ name: "a" }]);
    expect(calls).toEqual(["Bearer gho_stale", null]);
    await resolveReviewToken();
    expect(runs).toBe(2);
  });

  test("when the anonymous retry fails too, the refused message names gh and the overriding variables", async () => {
    setGhRunner(async () => token("gho_stale"));
    const { fetch, calls } = pageFetch((authorization) => new Response("", { status: authorization ? 401 : 404 }));
    const error = await githubPages(`${A}/repos/o/r/labels`, "the labels", "o/r", fetch).catch((caught) => caught as ToolError);
    expect(error.code).toBe("review_token_rejected");
    expect(error.message).toContain("gh auth token");
    expect(error.message).toContain("GH_TOKEN");
    expect(error.message).toContain("GITHUB_TOKEN");
    expect(calls).toEqual(["Bearer gho_stale", null]);
  });

  test("an environment token gets no anonymous retry and a 401 with no token does not crash", async () => {
    process.env.SECSTANT_REVIEW_GITHUB_TOKEN = "env-token";
    const first = pageFetch(() => new Response("", { status: 401 }));
    const refused = await githubPages(`${A}/repos/o/r/labels`, "the labels", "o/r", first.fetch).catch((caught) => caught as ToolError);
    expect(refused.message).toContain("SECSTANT_REVIEW_GITHUB_TOKEN");
    expect(first.calls).toEqual(["Bearer env-token"]);
    delete process.env.SECSTANT_REVIEW_GITHUB_TOKEN;
    setGhRunner(async () => ({ kind: "not_logged_in" }));
    const second = pageFetch(() => new Response("", { status: 401 }));
    const bare = await githubPages(`${A}/repos/o/r/labels`, "the labels", "o/r", second.fetch).catch((caught) => caught as ToolError);
    expect(bare.code).toBe("review_token_rejected");
    expect(bare.message).toContain("gh auth login");
  });
});

describe("token links", () => {
  test("the builder encodes the parameters and cuts the name to 40 characters", () => {
    const url = new URL(tokenLink({ name: "x".repeat(60), description: "a & b", owner: "some-org", permissions: { issues: "write", contents: "read" }, expiresIn: 90 }));
    expect(url.origin + url.pathname).toBe("https://github.com/settings/personal-access-tokens/new");
    expect(url.searchParams.get("name")).toBe("x".repeat(40));
    expect(url.searchParams.get("description")).toBe("a & b");
    expect(url.searchParams.get("target_name")).toBe("some-org");
    expect(url.searchParams.get("expires_in")).toBe("90");
    expect(url.searchParams.get("issues")).toBe("write");
    expect(url.searchParams.get("contents")).toBe("read");
  });

  test("the review link asks for issues write on the review owner with a generic description", () => {
    const url = new URL(reviewTokenLink("sigp/secstant-silver"));
    expect(url.searchParams.get("target_name")).toBe("sigp");
    expect(url.searchParams.get("issues")).toBe("write");
    expect(url.searchParams.get("contents")).toBeNull();
    expect(url.searchParams.get("name")).toContain("sigp");
    expect(url.searchParams.get("description")).toContain("for Secstant scans and PoC jobs");
  });

  test("the fine-grained and classic names differ, include the owner and fit 40 characters", () => {
    const fine = new URL(targetTokenLink("acme", "x")).searchParams.get("name")!;
    const classic = new URL(classicTokenLink(["acme", "other-organisation-with-a-long-name"])).searchParams.get("description")!;
    expect(fine).toContain("acme");
    expect(classic).toContain("acme");
    expect(classic).not.toBe(fine);
    expect(classic.length).toBeLessThanOrEqual(40);
    expect(classicTokenLink(["acme"])).toStartWith("https://github.com/settings/tokens/new?scopes=repo&description=");
  });

  test("the refused message names the source", () => {
    expect(refusedMessage("env")).toContain("SECSTANT_REVIEW_GITHUB_TOKEN");
    expect(refusedMessage("gh")).toContain("gh auth token");
  });
});

describe("target access hints", () => {
  const one = [{ owner: "acme", name: "private-repo" }];
  const many = [
    { owner: "acme", name: "a" },
    { owner: "acme", name: "b" },
  ];

  test("a single repository gets the contents read link with its owner and no text after the link", () => {
    const hint = targetAccessHint(one);
    expect(hint).toContain("select only acme/private-repo");
    expect(hint).toContain("target_name=acme");
    expect(hint).toContain("contents=read");
    expect(hint).not.toContain("settings/tokens/new");
    expect(hint).toMatch(/https:\/\/\S+$/);
  });

  test("several repositories of one owner are all named in the link text", () => {
    const hint = targetAccessHint(many);
    expect(hint).toContain("select all of acme/a and acme/b");
    expect(hint).not.toContain("settings/tokens/new");
  });

  test("several owners add the classic link as the last link", () => {
    const hint = targetAccessHint([...many, { owner: "other", name: "c" }]);
    expect(hint).toContain("target_name=acme");
    expect(hint).toContain("target_name=other");
    expect(hint).toMatch(/https:\/\/github\.com\/settings\/tokens\/new\?scopes=repo&description=\S+$/);
  });

  test("the wording follows the caller", () => {
    setSurface("cli");
    expect(targetAccessHint(one)).toContain("--token");
    setSurface("mcp");
    const hint = targetAccessHint(one);
    expect(hint).toContain("MCP server's environment and restart the server");
    expect(hint).not.toContain("--token");
  });

  test("repository names are read from clone urls and owner/name", () => {
    expect(repositoryNamesOf(["https://github.com/acme/x.git", "acme/y", "acme/x", null, "nonsense"])).toEqual([
      { owner: "acme", name: "x" },
      { owner: "acme", name: "y" },
    ]);
  });
});

function githubFetch(options: { privateRepos?: string[]; tokenStatus?: number; tokenCovers?: string[] }): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    const repository = /^\/([^/]+\/[^/]+)\/info\/refs$/.exec(url.pathname)?.[1] ?? "";
    const authorized = new Headers(init?.headers).has("authorization");
    if (authorized && options.tokenStatus) return new Response("", { status: options.tokenStatus });
    if ((options.privateRepos ?? []).includes(repository) && !(authorized && (options.tokenCovers ?? []).includes(repository))) return new Response("", { status: 404 });
    const line = `${"a".repeat(40)} HEAD\n`;
    return new Response((line.length + 4).toString(16).padStart(4, "0") + line + "0000", { headers: { "content-type": "application/x-git-upload-pack-advertisement" } });
  }) as typeof fetch;
}

describe("one token for several private repositories", () => {
  test("every private codebase is named in one error", async () => {
    const fetch = githubFetch({ privateRepos: ["acme/a", "acme/b", "other/c"] });
    const error = await checkTargets(
      [
        { key: "a", cloneUrl: "https://github.com/acme/a" },
        { key: "pub", cloneUrl: "https://github.com/acme/public" },
        { key: "b", cloneUrl: "https://github.com/acme/b" },
        { key: "c", cloneUrl: "https://github.com/other/c" },
      ],
      null,
      fetch,
    ).catch((caught) => caught as ToolError);
    expect(error.code).toBe("repository_not_accessible");
    expect(error.message).toContain("acme/a, acme/b, other/c are not public");
    expect(error.message).not.toContain("acme/public");
    expect(error.message).toContain("tokens/new?scopes=repo");
  });

  test("a token that covers some codebases still names the others", async () => {
    const fetch = githubFetch({ privateRepos: ["acme/a", "acme/b"], tokenCovers: ["acme/a"] });
    const error = await checkTargets(
      [
        { key: "a", cloneUrl: "https://github.com/acme/a" },
        { key: "b", cloneUrl: "https://github.com/acme/b" },
      ],
      "tok",
      fetch,
    ).catch((caught) => caught as ToolError);
    expect(error.message).toContain("acme/b");
    expect(error.message).toContain("organisation that requires approval");
  });

  test("when every codebase is readable the tokens are returned per codebase", async () => {
    const fetch = githubFetch({ privateRepos: ["acme/a"], tokenCovers: ["acme/a"] });
    const access = await checkTargets(
      [
        { key: "a", cloneUrl: "https://github.com/acme/a" },
        { key: "p", cloneUrl: "https://github.com/acme/p" },
      ],
      "tok",
      fetch,
    );
    expect([...access]).toEqual([["a", "tok"], ["p", null]]);
  });
});

describe("a rejected token and a missing one", () => {
  const repository = parseRepository("https://github.com/acme/a");

  test("a 401 says the token is expired or revoked and, for a private repository, gives the link", async () => {
    const error = await readAdvertisement(repository, "tok", githubFetch({ privateRepos: ["acme/a"], tokenStatus: 401 })).catch((caught) => caught as ToolError);
    expect(error.code).toBe("github_token_rejected");
    expect(error.status).toBe(401);
    expect(error.message).toContain("expired or revoked");
    expect(error.message).toContain("contents=read");
  });

  test("a 401 on a public repository says to unset the token", async () => {
    const error = await readAdvertisement(repository, "tok", githubFetch({ tokenStatus: 401 })).catch((caught) => caught as ToolError);
    expect(error.message).toContain("expired or revoked");
    expect(error.message).toContain("is public");
    expect(error.message).toContain("unset SECSTANT_GITHUB_TOKEN");
    expect(error.message).not.toContain("contents=read");
  });

  test("a 404 with a token adds the approval and collaborator sentences and the classic link", async () => {
    const error = await readAdvertisement(repository, "tok", githubFetch({ privateRepos: ["acme/a"] })).catch((caught) => caught as ToolError);
    expect(error.message).toContain("organisation that requires approval works once an owner approves it");
    expect(error.message).toContain("Outside collaborators");
    expect(error.message).toContain("tokens/new?scopes=repo");
  });

  test("the comparison check reports a rejected token the same way", async () => {
    const fetch = (async (input: string | URL | Request) => {
      const url = String(input instanceof Request ? input.url : input);
      return url.includes("/compare/") ? new Response("", { status: 401 }) : githubFetch({})(input);
    }) as typeof fetch;
    const error = await checkBaseIsAncestor(repository, "b".repeat(40), "c".repeat(40), "tok", fetch).catch((caught) => caught as ToolError);
    expect(error.message).toContain("expired or revoked");
  });
});

describe("hints on server side failures", () => {
  const failure = { code: "repository_not_accessible", message: "no access" };

  test("a scan or estimate error carries the link for the repository it sent", () => {
    const withAction = withFailureAction({ error: failure }, ["https://github.com/acme/a.git"]);
    expect(withAction.error?.action).toContain("select only acme/a");
    expect(jobFailureSentence(withAction.error!)).toContain("contents=read");
    expect(jobFailureSentence(failure, ["acme/a"])).toContain("target_name=acme");
  });

  test("a scan takes its repositories from the scan itself", () => {
    const scan = withFailureAction({ error: failure, repositories: [{ name: "a", clone_url: "https://github.com/acme/a", commit_sha: null }] });
    expect(scan.error?.action).toContain("acme/a");
  });

  test("a PoC job error carries the link and other errors are left alone", () => {
    expect(withTargetAccessHint(failure, "acme/a").message).toContain("select only acme/a");
    const other = { code: "scan_failed", message: "x" };
    expect(withTargetAccessHint(other, "acme/a")).toBe(other);
  });
});
