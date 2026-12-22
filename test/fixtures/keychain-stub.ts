import { appendFileSync } from "node:fs";
import { keychainTiming } from "../../src/service/credentials";

type Answer = number | null | "reject";

const settings = JSON.parse(process.env.SECSTANT_TEST_KEYCHAIN ?? "{}") as {
  platform: string;
  promptMs: number;
  noticeMs: number;
  answers: Record<string, Answer[]>;
  tokens: Record<string, string>;
  log: string;
};

keychainTiming.platform = settings.platform;
keychainTiming.promptMs = settings.promptMs;
keychainTiming.noticeMs = settings.noticeMs;

// The last answer of a list repeats. A call with a null answer never returns and keeps the process alive, as Bun.secrets does.
async function answered<T>(operation: string, name: string, value: T): Promise<T> {
  const call = `${operation} ${name.split(" ")[0]}`;
  const answers = settings.answers[call] ?? [0];
  const answer = answers.length > 1 ? answers.shift()! : answers[0];
  appendFileSync(settings.log, `start ${call}\n`);
  if (answer === null) await new Promise(() => setInterval(() => {}, 60_000));
  if (typeof answer === "number") await Bun.sleep(answer);
  appendFileSync(settings.log, `end ${call}\n`);
  if (answer === "reject") throw new Error("the keychain refused");
  return value;
}

(Bun as unknown as { secrets: unknown }).secrets = {
  get: ({ name }: { name: string }) => answered("get", name, settings.tokens[name.split(" ")[0]] ?? null),
  set: ({ name }: { name: string }) => answered("set", name, undefined),
  delete: ({ name }: { name: string }) => answered("delete", name, true),
};
