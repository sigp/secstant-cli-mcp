import { writeFileSync } from "node:fs";
import { join } from "node:path";

export function fixtureCli(home: string, options: { timeout?: number; env?: Record<string, string> } = {}) {
  const wrapper = join(home, "secstant");
  writeFileSync(wrapper, '#!/bin/sh\nexec "$FIXTURE_BUN" --no-env-file --preload ./test/fixtures/wait-service.ts src/index.ts "$@"\n', { mode: 0o700 });
  const cwd = join(import.meta.dir, "../..");
  const env = {
    PATH: home + ":" + process.env.PATH,
    FIXTURE_BUN: process.execPath,
    XDG_CONFIG_HOME: join(home, "config"),
    SECSTANT_CREDENTIALS_STORE: "file",
    SECSTANT_GH_LOGIN: "off",
    ...(options.env ?? { SECSTANT_NO_BROWSER: "1" }),
  };
  const spawn = (argv: string[], service?: string) => Bun.spawn(argv, {
    cwd, env: service ? { ...env, SECSTANT_SERVICE: service } : env, stdout: "pipe", stderr: "pipe",
    ...(options.timeout === undefined ? {} : { timeout: options.timeout, killSignal: "SIGKILL" }),
  });
  const run = (args: string[], service?: string) => spawn([wrapper, ...args], service);
  const runPrinted = (command: string, json = true, service?: string) => spawn(["/bin/sh", "-c", json ? command + " --json" : command], service);
  return { wrapper, cwd, env, run, runPrinted };
}
