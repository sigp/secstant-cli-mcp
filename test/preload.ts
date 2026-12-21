import { afterEach } from "bun:test";
import { setDefaultGhRunner } from "../src/service/github-token";

let calls = 0;

setDefaultGhRunner(async () => {
  calls += 1;
  return { kind: "not_logged_in" };
});

afterEach(() => {
  if (calls === 0) return;
  calls = 0;
  throw new Error("a test ran the gh process runner, set a runner with setGhRunner or an environment token");
});
