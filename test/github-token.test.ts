import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { refusedMessage, resolveReviewToken, reviewTokenLink, reviewTokenMissingMessage, setGhRunner, targetAccessHint, targetTokenLink, tokenLink } from "../src/service/github-token";

const previous = process.env.SECSTANT_REVIEW_GITHUB_TOKEN;

beforeEach(() => {
  delete process.env.SECSTANT_REVIEW_GITHUB_TOKEN;
});

afterEach(() => {
  setGhRunner(null);
  if (previous === undefined) delete process.env.SECSTANT_REVIEW_GITHUB_TOKEN;
  else process.env.SECSTANT_REVIEW_GITHUB_TOKEN = previous;
});

describe("review token resolution", () => {
  test("the environment variable wins and gh is not run", async () => {
    process.env.SECSTANT_REVIEW_GITHUB_TOKEN = "  env-token  ";
    let calls = 0;
    setGhRunner(async () => {
      calls += 1;
      return "gh-token";
    });
    expect(await resolveReviewToken()).toEqual({ token: "env-token", source: "env" });
    expect(calls).toBe(0);
  });

  test("an empty environment variable falls back to gh", async () => {
    process.env.SECSTANT_REVIEW_GITHUB_TOKEN = "   ";
    setGhRunner(async () => "gh-token");
    expect(await resolveReviewToken()).toEqual({ token: "gh-token", source: "gh" });
  });

  test("gh output is used and cached for the process", async () => {
    let calls = 0;
    setGhRunner(async () => {
      calls += 1;
      return "gh-token";
    });
    expect(await resolveReviewToken()).toEqual({ token: "gh-token", source: "gh" });
    expect(await resolveReviewToken()).toEqual({ token: "gh-token", source: "gh" });
    expect(calls).toBe(1);
  });

  test("a missing gh, a failed gh and empty output give no token", async () => {
    for (const runner of [async () => null, async () => { throw new Error("spawn gh ENOENT"); }]) {
      setGhRunner(runner);
      expect(await resolveReviewToken()).toBeUndefined();
    }
  });
});

describe("token links", () => {
  test("the builder encodes name, description, owner, expiry and permissions", () => {
    const url = new URL(tokenLink({ name: "x".repeat(60), description: "a & b", owner: "some-org", permissions: { issues: "write", contents: "read" }, expiresIn: 90 }));
    expect(url.origin + url.pathname).toBe("https://github.com/settings/personal-access-tokens/new");
    expect(url.searchParams.get("name")).toBe("x".repeat(40));
    expect(url.searchParams.get("description")).toBe("a & b");
    expect(url.searchParams.get("target_name")).toBe("some-org");
    expect(url.searchParams.get("expires_in")).toBe("90");
    expect(url.searchParams.get("issues")).toBe("write");
    expect(url.searchParams.get("contents")).toBe("read");
  });

  test("the review link asks for issues write on the review repository owner", () => {
    const url = new URL(reviewTokenLink("sigp/secstant-silver"));
    expect(url.searchParams.get("target_name")).toBe("sigp");
    expect(url.searchParams.get("issues")).toBe("write");
    expect(url.searchParams.get("contents")).toBeNull();
    expect(url.searchParams.get("name")!.length).toBeLessThanOrEqual(40);
  });

  test("the target link asks for contents read on the target owner", () => {
    const url = new URL(targetTokenLink("acme", "private-repo"));
    expect(url.searchParams.get("target_name")).toBe("acme");
    expect(url.searchParams.get("contents")).toBe("read");
    expect(url.searchParams.get("issues")).toBeNull();
  });

  test("messages name the fix, the link and the refused source", () => {
    const missing = reviewTokenMissingMessage("sigp/secstant-silver");
    expect(missing).toContain("gh auth login");
    expect(missing).toContain("SECSTANT_REVIEW_GITHUB_TOKEN");
    expect(missing).toContain("https://github.com/settings/personal-access-tokens/new?");
    expect(refusedMessage("env")).toContain("SECSTANT_REVIEW_GITHUB_TOKEN");
    expect(refusedMessage("gh")).toContain("gh");
  });
});

describe("target access hint", () => {
  test("it carries the contents read link, the owner and where to set the token", () => {
    const hint = targetAccessHint("acme", "private-repo");
    expect(hint).toContain("https://github.com/settings/personal-access-tokens/new?");
    expect(hint).toContain("target_name=acme");
    expect(hint).toContain("contents=read");
    expect(hint).toContain("SECSTANT_GITHUB_TOKEN");
    expect(hint).toContain("--token");
  });
});
