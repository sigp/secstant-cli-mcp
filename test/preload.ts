import { afterEach, beforeEach } from "bun:test";
import { resetGhState, setDefaultGhRunner } from "../src/service/github-token";

process.env.SECSTANT_GH_LOGIN = "off";

let calls = 0;

setDefaultGhRunner(async () => {
  calls += 1;
  return { kind: "not_logged_in" };
});

beforeEach(() => {
  resetGhState();
});

afterEach(() => {
  if (calls === 0) return;
  calls = 0;
  throw new Error("a test ran the gh process runner, set a runner with setGhRunner or an environment token");
});
