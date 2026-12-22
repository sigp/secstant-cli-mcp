import { mkdirSync, rmdirSync } from "node:fs";
import { flushOutput } from "../../src/kernel/output";
import { ServiceAuth } from "../../src/service/auth";
import { credentialsPath, lockTiming, readCredentials, readSignIn, removeCredentials, withCredentialsLock, writeCredentials } from "../../src/service/credentials";

const [scenario, ...args] = process.argv.slice(2);
const SERVICE = process.env.SECSTANT_SERVICE ?? "";
Object.assign(lockTiming, JSON.parse(process.env.SECSTANT_TEST_LOCK ?? "{}"));

const report = (value: unknown) => process.stdout.write(`${JSON.stringify(value)}\n`);
const outcome = (work: Promise<unknown>) => work.then(() => "ok", (error: Error) => error.message);
const credentials = {
  clientId: "client_1",
  apiUrl: "https://api.workos.invalid",
  accessToken: "access-2",
  refreshToken: "refresh-2",
  organizationId: "org_1",
  user: { id: "user_1", email: null, name: null },
};

const scenarios: Record<string, () => Promise<void>> = {
  async hold() {
    const open = new Set<unknown>();
    const { setInterval: start, clearInterval: stop } = globalThis;
    globalThis.setInterval = ((...input: Parameters<typeof start>) => {
      const timer = start(...input);
      open.add(timer);
      return timer;
    }) as typeof start;
    globalThis.clearInterval = ((timer: Parameters<typeof stop>[0]) => {
      open.delete(timer);
      stop(timer);
    }) as typeof stop;
    await withCredentialsLock(async () => {
      report({ held: Date.now(), heartbeats: open.size });
      await Bun.sleep(Number(args[0]));
      report({ released: Date.now() });
    });
    report({ heartbeats: open.size });
  },
  async wait() {
    const started = Date.now();
    const result = await outcome(withCredentialsLock(async () => report({ entered: Date.now() })));
    report({ result, waited: Date.now() - started });
  },
  async write() {
    await writeCredentials(SERVICE, credentials);
    report(readSignIn(SERVICE)?.tokens);
    process.exit();
  },
  async remove() {
    report(await removeCredentials(SERVICE));
    process.exit();
  },
  async concurrent() {
    report(await Promise.all([1, 2, 3].map(() => outcome(readCredentials(SERVICE)))));
    process.exit();
  },
  async twice() {
    report([await outcome(readCredentials(SERVICE)), await outcome(readCredentials(SERVICE))]);
    process.exit();
  },
  async rewrite() {
    const written = outcome(writeCredentials(SERVICE, credentials));
    await Bun.sleep(100);
    const during = outcome(readCredentials(SERVICE));
    await Bun.sleep(500);
    report([await outcome(readCredentials(SERVICE)), await during, await written]);
    process.exit();
  },
  async renew() {
    const blocked = `${credentialsPath()}.${process.pid}.tmp`;
    mkdirSync(blocked);
    let retries = 0;
    const auth = new ServiceAuth(SERVICE, null, () => ({ clientId: "client_1", apiUrl: "https://api.workos.invalid" }), {
      fetch: (async () => Response.json({ access_token: "access-2", refresh_token: "refresh-2", user: { id: "user_1" } })) as unknown as typeof fetch,
      sleep: async () => {
        retries += 1;
        if (retries === 2) rmdirSync(blocked);
      },
    });
    report([await auth.recover({ Authorization: `Bearer ${args[0]}` }), retries, readSignIn(SERVICE)?.tokens]);
    process.exit();
  },
  async output() {
    process.stdout.write("x".repeat(3_000_000));
    setInterval(() => {}, 60_000);
    await flushOutput();
    process.exit(3);
  },
};

await scenarios[scenario]();
