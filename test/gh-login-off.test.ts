import { afterAll, beforeAll, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const root = mkdtempSync(join(tmpdir(), "secstant-gh-off-"));
const bin = join(root, "bin");
const marker = join(root, "gh-ran");
const script = join(root, "probe.ts");
const module = join(import.meta.dir, "..", "src", "service", "github-token.ts");

beforeAll(() => {
  mkdirSync(bin);
  writeFileSync(join(bin, "gh"), `#!/bin/sh\necho ran > "${marker}"\necho gho_fake\n`);
  chmodSync(join(bin, "gh"), 0o755);
  writeFileSync(script, `import { resolveReviewToken } from ${JSON.stringify(module)};\nconsole.log(JSON.stringify((await resolveReviewToken())?.source ?? null));\n`);
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

function probe(env: Record<string, string | undefined>): string {
  const base: Record<string, string | undefined> = { ...process.env, PATH: `${bin}:/usr/bin:/bin`, SECSTANT_REVIEW_GITHUB_TOKEN: undefined, ...env };
  const clean = Object.fromEntries(Object.entries(base).filter(([, value]) => value !== undefined)) as Record<string, string>;
  const result = Bun.spawnSync([process.execPath, script], { env: clean, stdout: "pipe", stderr: "pipe", cwd: root });
  return result.stdout.toString().trim();
}

test("a spawned CLI process inherits SECSTANT_GH_LOGIN=off from the test run and never reaches gh", () => {
  expect(process.env.SECSTANT_GH_LOGIN).toBe("off");
  expect(probe({})).toBe("null");
  expect(existsSync(marker)).toBe(false);
});

test("0, false, no and any case of off also turn the gh login off", () => {
  for (const value of ["0", "false", "no", "OFF", " False "]) expect(probe({ SECSTANT_GH_LOGIN: value })).toBe("null");
  expect(existsSync(marker)).toBe(false);
});

test("without the switch the same process does run gh, so the check above is meaningful", () => {
  expect(probe({ SECSTANT_GH_LOGIN: undefined })).toBe('"gh"');
  expect(existsSync(marker)).toBe(true);
});
