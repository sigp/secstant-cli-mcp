import { spawnSync } from "node:child_process";
import { parseArgs } from "node:util";
import { UsageError, errorBody, errorText, exitCodeOf } from "./errors";
import { StatusLine, printable, showWelcome, type PanelLine } from "./output";

interface OptionSpec {
  type: "string" | "boolean";
  multiple?: boolean;
  short?: string;
  description: string;
  valueName?: string;
  hidden?: boolean;
}

export type OptionSpecs = Record<string, OptionSpec>;

export interface CommandSpec<C extends BaseContext = BaseContext> {
  path: string[];
  summary: string;
  usage?: string;
  details?: string;
  options?: OptionSpecs;
  positionals?: { min?: number; max?: number };
  pocOnly?: boolean;
  run(context: C, input: CommandInput): Promise<number | void>;
}

export interface CommandGroup<C extends BaseContext = BaseContext> {
  prefix: string[];
  summary: string;
  options: OptionSpecs;
  context(input: CommandInput): C;
  commands: CommandSpec<C>[];
  welcome?(input: CommandInput): readonly PanelLine[];
  pocAccess?(argv: readonly string[]): boolean;
}

type RawValue = string | boolean | (string | boolean)[] | undefined;

interface ResolvedCommand {
  group: CommandGroup | null;
  command: CommandSpec | null;
  path: string[];
  input: CommandInput;
}

interface MountedCommand {
  group: CommandGroup;
  command: CommandSpec;
  path: string[];
}

export type Channel = "cli" | "mcp";

const GLOBAL_OPTIONS: OptionSpecs = {
  json: { type: "boolean", description: "Print machine-readable JSON" },
  help: { type: "boolean", short: "h", description: "Show help" },
};

const VERSION_OPTION: OptionSpecs = {
  version: { type: "boolean", short: "v", description: "Print the version" },
};

declare const SECSTANT_CLI_VERSION: string | undefined;

export const STANDALONE_VERSION: string | null = typeof SECSTANT_CLI_VERSION === "string" ? SECSTANT_CLI_VERSION : null;

let resolvedVersion: string | null = STANDALONE_VERSION;

export class CommandInput {
  readonly positionals: string[];
  private readonly values: Record<string, RawValue>;

  constructor(positionals: string[], values: Record<string, RawValue>) {
    this.positionals = positionals;
    this.values = values;
  }

  has(name: string): boolean {
    return this.values[name] !== undefined;
  }

  flag(name: string): boolean {
    return this.values[name] === true;
  }

  string(name: string): string | undefined {
    const value = this.values[name];
    if (Array.isArray(value)) {
      const last = value.at(-1);
      return typeof last === "string" ? last : undefined;
    }
    return typeof value === "string" ? value : undefined;
  }

  list(name: string): string[] {
    const value = this.values[name];
    const raw = Array.isArray(value) ? value : value === undefined ? [] : [value];
    return raw
      .filter((item): item is string => typeof item === "string")
      .flatMap((item) => item.split(","))
      .map((item) => item.trim())
      .filter(Boolean);
  }

  rawList(name: string): string[] {
    const value = this.values[name];
    const raw = Array.isArray(value) ? value : value === undefined ? [] : [value];
    return raw.filter((item): item is string => typeof item === "string");
  }

  integer(name: string, bounds: { min?: number; max?: number } = {}): number | undefined {
    const value = this.string(name);
    if (value === undefined) return undefined;
    const parsed = Number(value);
    if (!Number.isInteger(parsed)) throw new UsageError(`--${name} must be an integer, got "${value}"`);
    if (bounds.min !== undefined && parsed < bounds.min) throw new UsageError(`--${name} must be at least ${bounds.min}`);
    if (bounds.max !== undefined && parsed > bounds.max) throw new UsageError(`--${name} must be at most ${bounds.max}`);
    return parsed;
  }

  positional(index: number, label: string): string {
    const value = this.positionals[index];
    if (value === undefined || value === "") throw new UsageError(`missing ${label}`);
    return value;
  }
}

function mountedCommands(groups: readonly CommandGroup[]): MountedCommand[] {
  return groups.flatMap((group) => group.commands.map((command) => ({ group, command, path: [...group.prefix, ...command.path] })));
}

type Visible = (group: CommandGroup, command: CommandSpec) => boolean;

function visibility(argv: readonly string[]): Visible {
  const access = new Map<CommandGroup, boolean>();
  return (group, command) => {
    if (!command.pocOnly) return true;
    if (!access.has(group)) {
      let shown = false;
      try {
        shown = group.pocAccess?.(argv) === true;
      } catch {
        shown = false;
      }
      access.set(group, shown);
    }
    return access.get(group) === true;
  };
}

function knownOptions(groups: readonly CommandGroup[]): OptionSpecs {
  return Object.assign({}, ...groups.map((group) => group.options), GLOBAL_OPTIONS) as OptionSpecs;
}

function startsWith(path: readonly string[], prefix: readonly string[]): boolean {
  return prefix.every((part, index) => path[index] === part);
}

function commandWords(argv: readonly string[], valueOptions: ReadonlySet<string>): { word: string; index: number }[] {
  const words: { word: string; index: number }[] = [];
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === "--") break;
    if (token.startsWith("-")) {
      if (valueOptions.has(token)) index += 1;
      continue;
    }
    words.push({ word: token, index });
  }
  return words;
}

function toParseArgsOptions(specs: OptionSpecs) {
  const options: Record<string, { type: "string" | "boolean"; multiple?: boolean; short?: string }> = {};
  for (const [name, spec] of Object.entries(specs)) {
    options[name] = { type: spec.type, ...(spec.multiple ? { multiple: true } : {}), ...(spec.short ? { short: spec.short } : {}) };
  }
  return options;
}

function unknownOption(option: string): UsageError {
  return new UsageError(`unknown option '${option}', to pass it as an argument, put it after '--'`);
}

function resolveCommand(groups: readonly CommandGroup[], argv: readonly string[], visible: Visible): ResolvedCommand {
  const known = knownOptions(groups);
  const valueOptions = new Set(
    Object.entries(known)
      .filter(([, spec]) => spec.type === "string")
      .map(([name]) => `--${name}`),
  );
  const words = commandWords(argv, valueOptions);
  const mounted = mountedCommands(groups);
  let best: MountedCommand | null = null;
  for (const candidate of mounted) {
    if (candidate.path.length > words.length) continue;
    if (candidate.path.every((part, index) => words[index].word === part)) {
      if (!best || candidate.path.length > best.path.length) best = candidate;
    }
  }

  if (!best) {
    const shown = mounted.filter((entry) => visible(entry.group, entry.command));
    const path: string[] = [];
    for (const { word } of words) {
      const candidate = [...path, word];
      if (!shown.some((entry) => startsWith(entry.path, candidate))) break;
      path.push(word);
    }
    if (path.length === 0 && words.length > 0) {
      for (const token of argv.slice(0, words[0].index)) {
        const name = /^--([^=]+)/.exec(token)?.[1];
        if (name !== undefined && !(name in known)) throw unknownOption(`--${name}`);
      }
    }
    const remaining = argv.filter((_, index) => !words.slice(0, path.length).some((word) => word.index === index));
    const parsed = parseArgs({
      args: remaining,
      options: toParseArgsOptions(known),
      allowPositionals: true,
      strict: false,
    });
    return {
      group: null,
      command: null,
      path,
      input: new CommandInput(parsed.positionals, parsed.values as Record<string, RawValue>),
    };
  }

  const consumed = new Set(words.slice(0, best.path.length).map((word) => word.index));
  const remaining = argv.filter((_, index) => !consumed.has(index));
  const specs = { ...GLOBAL_OPTIONS, ...best.group.options, ...(best.command.options ?? {}) };
  let parsed;
  try {
    parsed = parseArgs({ args: remaining, options: toParseArgsOptions(specs), allowPositionals: true, strict: true });
  } catch (error) {
    const option = (error as { code?: unknown }).code === "ERR_PARSE_ARGS_UNKNOWN_OPTION"
      ? /^Unknown option '([^']+)'/.exec((error as Error).message)?.[1]
      : undefined;
    if (option) throw unknownOption(option);
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  const input = new CommandInput(parsed.positionals, parsed.values as Record<string, RawValue>);
  if (!input.flag("help")) {
    const min = best.command.positionals?.min ?? 0;
    const max = best.command.positionals?.max;
    if (input.positionals.length < min) {
      throw new UsageError(`missing argument: secstant ${best.path.join(" ")} ${best.command.usage ?? ""}`.trim());
    }
    if (max !== undefined && input.positionals.length > max) {
      throw new UsageError(`unexpected argument "${input.positionals[max]}"`);
    }
  }
  return { group: best.group, command: best.command, path: best.path, input };
}

function optionLines(specs: OptionSpecs): string[] {
  const entries = Object.entries(specs).filter(([, spec]) => !spec.hidden);
  const labels = entries.map(([name, spec]) => {
    const short = spec.short ? `-${spec.short}, ` : "    ";
    const value = spec.type === "string" ? ` <${spec.valueName ?? "value"}>` : "";
    const repeat = spec.multiple ? " ..." : "";
    return `${short}--${name}${value}${repeat}`;
  });
  const width = Math.max(0, ...labels.map((label) => label.length));
  return entries.map(([, spec], index) => `  ${labels[index].padEnd(width)}  ${spec.description}`);
}

function commandHelp(group: CommandGroup, command: CommandSpec): string {
  const path = [...group.prefix, ...command.path];
  const lines = [`Usage: secstant ${path.join(" ")}${command.usage ? ` ${command.usage}` : ""} [options]`, "", command.summary];
  if (command.details) lines.push("", command.details);
  if (command.options && Object.keys(command.options).length > 0) {
    lines.push("", "Options:", ...optionLines(command.options));
  }
  lines.push("", "Global options:", ...optionLines({ ...group.options, ...GLOBAL_OPTIONS }));
  return lines.join("\n");
}

function owningGroup(groups: readonly CommandGroup[], path: readonly string[]): CommandGroup | null {
  let owner: CommandGroup | null = null;
  for (const group of groups) {
    if (!startsWith(path, group.prefix)) continue;
    if (!owner || group.prefix.length > owner.prefix.length) owner = group;
  }
  return owner;
}

function treeHelp(groups: readonly CommandGroup[], visible: Visible, path: string[] = []): string {
  const owner = owningGroup(groups, path);
  const prefix = owner?.prefix ?? [];
  const atGroupRoot = path.length === prefix.length;
  const rows = (owner?.commands ?? [])
    .filter((command) => visible(owner!, command))
    .map((command) => ({ words: [...prefix, ...command.path], usage: command.usage, summary: command.summary }))
    .filter((row) => startsWith(row.words, path))
    .map((row) => ({ label: `secstant ${row.words.join(" ")}${row.usage ? ` ${row.usage}` : ""}`, summary: row.summary }));
  const nested = atGroupRoot
    ? groups
        .filter((group) => group !== owner && group.prefix.length > prefix.length && startsWith(group.prefix, prefix))
        .map((group) => ({ label: `secstant ${group.prefix.join(" ")}`, summary: group.summary }))
    : [];
  const width = Math.min(48, Math.max(0, ...[...rows, ...nested].map((row) => row.label.length)));
  const line = (row: { label: string; summary: string }) =>
    row.label.length > width ? `  ${row.label}\n  ${"".padEnd(width)}  ${row.summary}` : `  ${row.label.padEnd(width)}  ${row.summary}`;
  const title = !owner || !atGroupRoot
    ? `Commands under "secstant ${path.join(" ")}":`
    : prefix.length > 0
      ? `secstant ${prefix.join(" ")}: ${owner.summary}.`
      : `${owner.summary}.`;
  const scope = prefix.length > 0 ? `${prefix.join(" ")} ` : "";
  const lines = [
    title,
    "",
    ...rows.map(line),
    ...(nested.length > 0 ? ["", ...nested.map(line)] : []),
    "",
    "Global options:",
    ...optionLines({ ...(owner?.options ?? {}), ...GLOBAL_OPTIONS, ...(path.length === 0 ? VERSION_OPTION : {}) }),
    "",
    `Run \`secstant ${scope}<command> --help\` for the options of one command.`,
  ];
  return lines.join("\n");
}

export function cliVersion(): string {
  if (resolvedVersion === null) {
    const result = spawnSync("git", ["-C", import.meta.dir, "rev-parse", "--short", "HEAD"], { encoding: "utf-8" });
    resolvedVersion = result.status === 0 ? result.stdout.trim() : "unknown";
  }
  return resolvedVersion;
}

export function userAgent(channel: Channel): string {
  return `secstant-cli/${cliVersion()} (${process.platform}-${process.arch}; ${channel})`;
}

export class BaseContext {
  readonly json: boolean;
  readonly status: StatusLine;
  readonly channel: Channel;

  constructor(input: CommandInput, channel: Channel = "cli") {
    this.json = input.flag("json");
    this.status = new StatusLine();
    this.channel = channel;
  }

  get userAgent(): string {
    return userAgent(this.channel);
  }

  print(text: string): void {
    this.status.clear();
    const safe = printable(text);
    process.stdout.write(safe.endsWith("\n") ? safe : `${safe}\n`);
  }

  printJson(value: unknown): void {
    this.status.clear();
    process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
  }

  output(value: unknown, human: () => string): void {
    if (this.json) this.printJson(value);
    else this.print(human());
  }

  info(text: string): void {
    this.status.log(text);
  }

  async busy<T>(text: string, run: () => Promise<T>): Promise<T> {
    this.status.busy(text, true);
    try {
      return await run();
    } finally {
      this.status.clear();
    }
  }

  warn(text: string): void {
    this.status.log(`warning: ${text}`);
  }
}

function helpCommand(groups: readonly CommandGroup[], argv: readonly string[]): string {
  const words = argv.filter((word) => !word.startsWith("-"));
  const paths = groups.flatMap((group) => group.commands.map((command) => [...group.prefix, ...command.path]));
  let depth = 0;
  while (depth < words.length && paths.some((path) => words.slice(0, depth + 1).every((word, index) => path[index] === word))) depth += 1;
  return ["secstant", ...words.slice(0, depth), "--help"].join(" ");
}

export async function main(argv: string[], groups: readonly CommandGroup[]): Promise<number> {
  if (argv.length === 1 && (argv[0] === "--version" || argv[0] === "-v")) {
    process.stdout.write(`secstant ${cliVersion()}\n`);
    return 0;
  }
  let json = argv.includes("--json");
  try {
    const helpRequested = argv[0] === "help";
    const visible = visibility(argv);
    const resolved = resolveCommand(groups, helpRequested ? argv.slice(1) : argv, visible);
    json = resolved.input.flag("json");
    if (!resolved.command || !resolved.group) {
      const unknown = resolved.input.positionals[0];
      const entered = groups.find((group) => group.prefix.join(" ") === resolved.path.join(" "));
      const plain = !unknown && !helpRequested && !resolved.input.flag("help") && !json;
      if (entered?.welcome && plain && process.stdout.isTTY) {
        await showWelcome(entered.welcome(resolved.input), process.stdout);
        return 0;
      }
      if (unknown === "secstant" && !helpRequested) {
        const rest = argv.slice(argv.indexOf("secstant") + 1).join(" ");
        process.stderr.write(`error: the command name is repeated, run: secstant ${rest}\n`);
        return 2;
      }
      process.stdout.write(`${treeHelp(groups, visible, resolved.path)}\n`);
      if (unknown && !helpRequested && !resolved.input.flag("help")) {
        process.stderr.write(`\nunknown command: ${[...resolved.path, unknown].join(" ")}\n`);
        return 2;
      }
      return argv.length === 0 || helpRequested || resolved.input.flag("help") || resolved.path.length > 0 ? 0 : 2;
    }
    if (helpRequested || resolved.input.flag("help")) {
      process.stdout.write(`${commandHelp(resolved.group, resolved.command)}\n`);
      return 0;
    }
    const context = resolved.group.context(resolved.input);
    try {
      const code = await resolved.command.run(context, resolved.input);
      return typeof code === "number" ? code : 0;
    } finally {
      context.status.clear();
    }
  } catch (error) {
    const { status, code, message, ...fields } = errorBody(error);
    if (json) {
      process.stdout.write(`${JSON.stringify({ ok: false, error: message, ...(status ? { status } : {}), ...(code ? { code } : {}), ...fields }, null, 2)}\n`);
    }
    process.stderr.write(`${process.stderr.isTTY ? "\r\x1b[2K" : ""}error: ${errorText(error)}\n`);
    if (error instanceof UsageError) process.stderr.write(`Run \`${helpCommand(groups, argv)}\` for usage.\n`);
    return exitCodeOf(error);
  }
}
