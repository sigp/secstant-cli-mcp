import { keychainTiming } from "../../src/service/credentials";

const settings = JSON.parse(process.env.SECSTANT_TEST_KEYCHAIN ?? "{}") as {
  prompts: boolean;
  quickMs: number;
  promptMs: number;
  noticeMs: number;
  probeMs: number | null;
  getMs: number | null;
  tokens: Record<string, string>;
};

keychainTiming.prompts = settings.prompts;
keychainTiming.quickMs = settings.quickMs;
keychainTiming.promptMs = settings.promptMs;
keychainTiming.noticeMs = settings.noticeMs;

function after<T>(ms: number | null, value: T): Promise<T> {
  return ms === null ? new Promise<T>(() => {}) : Bun.sleep(ms).then(() => value);
}

(Bun as unknown as { secrets: unknown }).secrets = {
  get: ({ name }: { name: string }) => (name === "availability-check" ? after(settings.probeMs, null) : after(settings.getMs, settings.tokens[name.split(" ")[0]] ?? null)),
  set: async () => {},
  delete: async () => true,
};
