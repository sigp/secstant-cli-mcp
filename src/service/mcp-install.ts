import { existsSync, mkdtempSync, readFileSync, rmSync, unlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { ToolError, UsageError } from "../kernel/errors";
import { readJsonEntry, withEntry, withoutEntry, writeJsonFile, type JsonEntryFile, type JsonEntryLocation } from "./json-entry";

const SERVER_NAME = "secstant";

export interface McpLaunch {
  command: string;
  args: string[];
}

export const CLIENT_IDS = ["claude-code", "codex", "vscode", "antigravity"] as const;
export type ClientId = (typeof CLIENT_IDS)[number];
type JsonClientId = "vscode" | "antigravity";

export const CLIENT_NAMES: Record<ClientId, string> = {
  "claude-code": "Claude Code",
  codex: "Codex",
  vscode: "VS Code",
  antigravity: "Antigravity",
};

const CLIENT_BINARIES: Record<ClientId, string> = {
  "claude-code": "claude",
  codex: "codex",
  vscode: "code",
  antigravity: "agy",
};

export type InstallOutcome = "added" | "already_configured" | "not_found" | "failed";
export type RemovalOutcome = "removed" | "kept" | "absent" | "not_found" | "failed";
export type ClaudeCodeRemoval = "removed" | "kept" | "absent";

export interface InstallResult {
  client: ClientId;
  name: string;
  outcome: InstallOutcome;
  file?: string;
  code?: string;
  error?: string;
}

export interface RemovalResult {
  client: ClientId;
  name: string;
  outcome: RemovalOutcome;
  file?: string;
  code?: string;
  error?: string;
}

export interface ExecutableRemoval {
  path: string | null;
  removed: boolean;
  error?: string;
}

type Registration = "matches" | "absent" | "keep";

// Defined only by the native compilation step, never in the runnable JS bundle.
declare const SECSTANT_NATIVE_BUILD: boolean | undefined;

export function installedExecutable(): string | null {
  return typeof SECSTANT_NATIVE_BUILD !== "undefined" && SECSTANT_NATIVE_BUILD ? process.execPath : null;
}

export function mcpLaunch(): McpLaunch {
  return { command: process.execPath, args: installedExecutable() ? ["mcp"] : [Bun.main, "mcp"] };
}

export function quoted(value: string): string {
  return /^[A-Za-z0-9_/.:@%+=,-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`;
}

function commandLine(words: readonly string[]): string {
  return words.map(quoted).join(" ");
}

const ADD_ARGUMENTS: Record<ClientId, (launch: McpLaunch) => string[]> = {
  "claude-code": (launch) => ["mcp", "add", "--scope", "user", SERVER_NAME, "--", launch.command, ...launch.args],
  codex: (launch) => ["mcp", "add", SERVER_NAME, "--", launch.command, ...launch.args],
  vscode: (launch) => ["--add-mcp", JSON.stringify({ name: SERVER_NAME, type: "stdio", ...launch })],
  antigravity: (launch) => ["mcp", "add", SERVER_NAME, "--", launch.command, ...launch.args],
};

export function mcpConfiguration(launch: McpLaunch): { mcpServers: Record<string, McpLaunch> } {
  return { mcpServers: { [SERVER_NAME]: { command: launch.command, args: launch.args } } };
}

export function clientCommands(launch: McpLaunch): Record<string, string> {
  return Object.fromEntries(CLIENT_IDS.map((id) => [CLIENT_NAMES[id], commandLine([CLIENT_BINARIES[id], ...ADD_ARGUMENTS[id](launch)])]));
}

export function vscodeConfigPath(): string {
  const user =
    process.platform === "darwin"
      ? join(homedir(), "Library", "Application Support", "Code", "User")
      : process.platform === "win32"
        ? join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "Code", "User")
        : join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "Code", "User");
  return join(user, "mcp.json");
}

export function antigravityConfigPath(): string {
  return join(homedir(), ".gemini", "config", "mcp_config.json");
}

const CONFIG_LOCATIONS: Record<ClientId, () => string[]> = {
  "claude-code": () => [process.env.CLAUDE_CONFIG_DIR || join(homedir(), ".claude"), join(homedir(), ".claude.json")],
  codex: () => [process.env.CODEX_HOME || join(homedir(), ".codex")],
  vscode: () => [dirname(vscodeConfigPath())],
  antigravity: () => [dirname(antigravityConfigPath()), join(homedir(), ".gemini", "antigravity")],
};

function clientCli(client: ClientId): string | null {
  return Bun.which(CLIENT_BINARIES[client]);
}

function hasConfig(client: ClientId): boolean {
  return CONFIG_LOCATIONS[client]().some((path) => existsSync(path));
}

export function detectClients(): Record<ClientId, boolean> {
  return Object.fromEntries(CLIENT_IDS.map((id) => [id, clientCli(id) !== null || hasConfig(id)])) as Record<ClientId, boolean>;
}

interface RunResult {
  success: boolean;
  exitCode: number | null;
  stdout: string;
  output: string;
}

function run(command: string, args: string[], options: { cwd?: string; env?: NodeJS.ProcessEnv } = {}): RunResult {
  try {
    const result = Bun.spawnSync([command, ...args], { ...options, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    const stdout = result.stdout.toString();
    return { success: result.success, exitCode: result.exitCode, stdout, output: `${stdout}${result.stderr.toString()}`.trim() };
  } catch (error) {
    return { success: false, exitCode: null, stdout: "", output: error instanceof Error ? error.message : String(error) };
  }
}

// Codex merges the .codex directory of the project it runs in, while its remove command changes only the user's file.
function runCodex(codex: string, args: string[]): RunResult {
  const cwd = mkdtempSync(join(tmpdir(), "secstant-codex-"));
  const codexHome = process.env.CODEX_HOME;
  try {
    return run(resolve(codex), args, { cwd, env: { ...process.env, PWD: cwd, ...(codexHome ? { CODEX_HOME: resolve(codexHome) } : {}) } });
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

function failureCode(client: ClientId): string {
  return `${client.replace("-", "_")}_failed`;
}

class ClientError extends ToolError {
  readonly reason: string;

  constructor(client: ClientId, reason: string, advice: string) {
    super(failureCode(client), `${reason}. ${advice}`);
    this.reason = reason;
  }
}

function commandFailure(client: ClientId, args: string[], result: RunResult): ClientError {
  const binary = CLIENT_BINARIES[client];
  const shown = args.slice(0, binary === "code" ? 1 : 2).join(" ");
  return new ClientError(
    client,
    `\`${binary} ${shown}\` failed${result.exitCode === null ? "" : ` with exit code ${result.exitCode}`}${result.output ? ` (${result.output})` : ""}`,
    `Run it yourself: ${commandLine([binary, ...args])}`,
  );
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sameArguments(value: unknown, launch: McpLaunch): boolean {
  return Array.isArray(value) && value.length === launch.args.length && launch.args.every((arg, index) => arg === value[index]);
}

function emptyEnvironment(value: unknown): boolean {
  return value === undefined || value === null || (isObject(value) && Object.keys(value).length === 0);
}

function onlyKeys(entry: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(entry).every((key) => keys.includes(key));
}

// Read the user-scope entry. Claude's human-readable "mcp get" output flattens
// the argument array and can describe a project entry with the same name.
function claudeRegistration(launch: McpLaunch): Registration {
  const configDir = process.env.CLAUDE_CONFIG_DIR;
  // Claude uses the legacy file whenever it exists, even if it has no servers.
  const paths = [join(configDir || join(homedir(), ".claude"), ".config.json"), join(configDir || homedir(), ".claude.json")];
  for (const path of paths) {
    try {
      const entry = JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, "")).mcpServers?.[SERVER_NAME];
      if (entry === undefined) return "absent";
      const matches = isObject(entry) && entry.type === "stdio" && entry.command === launch.command && sameArguments(entry.args, launch) &&
        emptyEnvironment(entry.env) && onlyKeys(entry, ["type", "command", "args", "env"]);
      return matches ? "matches" : "keep";
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") return "keep";
    }
  }
  return "absent";
}

function codexRegistration(codex: string, launch: McpLaunch): Registration {
  const args = ["mcp", "list", "--json"];
  const listed = runCodex(codex, args);
  let servers: unknown;
  try {
    servers = listed.success ? JSON.parse(listed.stdout) : undefined;
  } catch {
    servers = undefined;
  }
  if (!Array.isArray(servers)) throw commandFailure("codex", args, listed);
  const entry: unknown = servers.find((server) => isObject(server) && server.name === SERVER_NAME);
  if (entry === undefined) return "absent";
  const transport = isObject(entry) ? entry.transport : undefined;
  const matches = isObject(entry) && entry.enabled !== false && isObject(transport) && transport.type === "stdio" && transport.command === launch.command && sameArguments(transport.args, launch) &&
    emptyEnvironment(transport.env) && (transport.env_vars === undefined || (Array.isArray(transport.env_vars) && transport.env_vars.length === 0)) &&
    (transport.cwd === undefined || transport.cwd === null);
  return matches ? "matches" : "keep";
}

interface JsonClient {
  location: () => JsonEntryLocation;
  matches: (entry: Record<string, unknown>, launch: McpLaunch) => boolean;
  entry: (launch: McpLaunch) => Record<string, unknown>;
}

const JSON_CLIENTS: Record<JsonClientId, JsonClient> = {
  vscode: {
    location: () => ({ path: vscodeConfigPath(), key: "servers", name: SERVER_NAME, comments: true }),
    matches: (entry, launch) =>
      entry.type === "stdio" && entry.command === launch.command && sameArguments(entry.args, launch) && emptyEnvironment(entry.env) &&
      onlyKeys(entry, ["type", "command", "args", "env"]),
    entry: (launch) => ({ type: "stdio", command: launch.command, args: launch.args }),
  },
  antigravity: {
    location: () => ({ path: antigravityConfigPath(), key: "mcpServers", name: SERVER_NAME, comments: false }),
    matches: (entry, launch) =>
      entry.command === launch.command && sameArguments(entry.args, launch) && emptyEnvironment(entry.env) &&
      (entry.disabled === undefined || entry.disabled === false) && onlyKeys(entry, ["command", "args", "env", "disabled"]),
    entry: (launch) => ({ command: launch.command, args: launch.args }),
  },
};

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function jsonFailure(client: JsonClientId, action: "read" | "write", error: unknown): ClientError {
  const { path } = JSON_CLIENTS[client].location();
  return new ClientError(client, `Could not ${action} the ${CLIENT_NAMES[client]} MCP configuration ${path} (${messageOf(error)})`, "The file was not changed.");
}

function jsonClientState(client: JsonClientId, launch: McpLaunch): { file: JsonEntryFile; registration: Registration } {
  const spec = JSON_CLIENTS[client];
  try {
    const file = readJsonEntry(spec.location());
    const registration = !file.property ? "absent" : isObject(file.value) && spec.matches(file.value, launch) ? "matches" : "keep";
    return { file, registration };
  } catch (error) {
    throw jsonFailure(client, "read", error);
  }
}

function editJsonClient(client: JsonClientId, file: JsonEntryFile, edited: () => string): void {
  try {
    writeJsonFile(file, edited());
  } catch (error) {
    throw jsonFailure(client, "write", error);
  }
}

function keptError(client: ClientId, removal: string): ToolError {
  return new ToolError(failureCode(client), `Kept the existing ${CLIENT_NAMES[client]} configuration. To replace it, inspect it first, then ${removal}`);
}

function installResult(client: ClientId, outcome: InstallOutcome, file?: string): InstallResult {
  return { client, name: CLIENT_NAMES[client], outcome, ...(file ? { file } : {}) };
}

export function addToClaudeCode(launch: McpLaunch): InstallResult {
  const claude = clientCli("claude-code");
  if (!claude) return installResult("claude-code", "not_found");
  const add = ADD_ARGUMENTS["claude-code"](launch);
  const first = run(claude, add);
  if (first.success) return installResult("claude-code", "added");
  const existing = claudeRegistration(launch);
  if (existing === "matches") return installResult("claude-code", "already_configured");
  if (existing === "keep") throw keptError("claude-code", "run: claude mcp remove --scope user secstant");
  throw commandFailure("claude-code", add, first);
}

function addToCodex(launch: McpLaunch): InstallResult {
  const codex = clientCli("codex");
  if (!codex) return installResult("codex", "not_found");
  const existing = codexRegistration(codex, launch);
  if (existing === "matches") return installResult("codex", "already_configured");
  if (existing === "keep") throw keptError("codex", "run: codex mcp remove secstant");
  const add = ADD_ARGUMENTS.codex(launch);
  const added = runCodex(codex, add);
  if (!added.success) throw commandFailure("codex", add, added);
  return installResult("codex", "added");
}

function addToJsonClient(client: JsonClientId, launch: McpLaunch): InstallResult {
  const cli = clientCli(client);
  if (!cli && !hasConfig(client)) return installResult(client, "not_found");
  const state = jsonClientState(client, launch);
  if (state.registration === "matches") return installResult(client, "already_configured");
  if (state.registration === "keep") throw keptError(client, `remove the secstant server from ${state.file.path}`);
  if (cli) {
    const add = ADD_ARGUMENTS[client](launch);
    const added = run(cli, add);
    if (!added.success) throw commandFailure(client, add, added);
    return installResult(client, "added");
  }
  const spec = JSON_CLIENTS[client];
  editJsonClient(client, state.file, () => withEntry(state.file, spec.location(), spec.entry(launch)));
  return installResult(client, "added", state.file.path);
}

function failedResult(client: ClientId, error: unknown): { client: ClientId; name: string; outcome: "failed"; code: string; error: string } {
  return { client, name: CLIENT_NAMES[client], outcome: "failed", code: error instanceof ToolError ? error.code : failureCode(client), error: messageOf(error) };
}

export function installClients(clients: readonly ClientId[], launch: McpLaunch): InstallResult[] {
  return clients.map((client) => {
    try {
      if (client === "claude-code") return addToClaudeCode(launch);
      if (client === "codex") return addToCodex(launch);
      return addToJsonClient(client, launch);
    } catch (error) {
      return failedResult(client, error);
    }
  });
}

export function removeFromClaudeCode(launch: McpLaunch): ClaudeCodeRemoval {
  const claude = clientCli("claude-code");
  if (!claude) return "absent";
  const existing = claudeRegistration(launch);
  if (existing === "absent") return "absent";
  if (existing === "keep") return "kept";
  return run(claude, ["mcp", "remove", "--scope", "user", SERVER_NAME]).success ? "removed" : "kept";
}

function removalResult(client: ClientId, outcome: RemovalOutcome, extra: Partial<RemovalResult> = {}): RemovalResult {
  return { client, name: CLIENT_NAMES[client], outcome, ...extra };
}

function removeFromCodex(launch: McpLaunch): RemovalResult {
  const codex = clientCli("codex");
  if (!codex) return removalResult("codex", hasConfig("codex") ? "not_found" : "absent");
  const existing = codexRegistration(codex, launch);
  if (existing !== "matches") return removalResult("codex", existing === "keep" ? "kept" : "absent");
  const args = ["mcp", "remove", SERVER_NAME];
  const removed = runCodex(codex, args);
  if (!removed.success) throw commandFailure("codex", args, removed);
  return removalResult("codex", "removed");
}

function removeFromJsonClient(client: JsonClientId, launch: McpLaunch): RemovalResult {
  const state = jsonClientState(client, launch);
  if (state.registration !== "matches") return removalResult(client, state.registration === "keep" ? "kept" : "absent");
  const cli = client === "antigravity" ? clientCli(client) : null;
  if (cli) {
    const args = ["mcp", "remove", SERVER_NAME];
    const removed = run(cli, args);
    if (!removed.success) throw commandFailure(client, args, removed);
    return removalResult(client, "removed");
  }
  editJsonClient(client, state.file, () => withoutEntry(state.file, JSON_CLIENTS[client].location()));
  return removalResult(client, "removed", { file: state.file.path });
}

function removalByHand(client: ClientId): string {
  if (client === "claude-code") return "run: claude mcp remove --scope user secstant";
  if (client === "codex") return "run: codex mcp remove secstant";
  return `delete the secstant server from ${JSON_CLIENTS[client].location().path}`;
}

export function removeClients(clients: readonly ClientId[], launch: McpLaunch): RemovalResult[] {
  return clients.map((client) => {
    try {
      if (client === "claude-code") return removalResult(client, removeFromClaudeCode(launch));
      if (client === "codex") return removeFromCodex(launch);
      return removeFromJsonClient(client, launch);
    } catch (error) {
      const reason = error instanceof ClientError ? error.reason : messageOf(error);
      return {
        ...failedResult(client, error),
        error: `Could not remove Secstant from ${CLIENT_NAMES[client]}. ${reason}. To remove it yourself, ${removalByHand(client)}`,
      };
    }
  });
}

export function clientSelection(input: { has(name: string): boolean; list(name: string): string[]; flag(name: string): boolean }): ClientId[] | null {
  const named = input.list("client");
  if (input.flag("all")) {
    if (input.has("client")) throw new UsageError("use either --all or --client, not both");
    return [...CLIENT_IDS];
  }
  if (!input.has("client")) return null;
  if (!named.length) throw new UsageError(`--client needs a name, use one or more of: ${CLIENT_IDS.join(", ")}`);
  for (const name of named) {
    if (!(CLIENT_IDS as readonly string[]).includes(name)) throw new UsageError(`unknown client "${name}", use one of: ${CLIENT_IDS.join(", ")}`);
  }
  return CLIENT_IDS.filter((id) => named.includes(id));
}

export interface PickerStreams {
  input: NodeJS.ReadableStream;
  output: NodeJS.WritableStream;
}

export async function pickClients(question: string, detected: Record<ClientId, boolean>, streams: PickerStreams): Promise<ClientId[] | "interrupted"> {
  const marked = new Set(CLIENT_IDS.filter((id) => detected[id]));
  const terminal = createInterface({ input: streams.input, output: streams.output });
  const lines = terminal[Symbol.asyncIterator]();
  let open = true;
  let interrupted = false;
  terminal.once("SIGINT", () => {
    interrupted = true;
    terminal.close();
  });
  terminal.once("close", () => (open = false));
  terminal.setPrompt("Type numbers to change the marks, or press Enter to confirm: ");
  const list = () =>
    CLIENT_IDS.map((id, index) => `  ${index + 1}. [${marked.has(id) ? "x" : " "}] ${CLIENT_NAMES[id]}${detected[id] ? "" : " (not detected)"}`).join("\n");
  try {
    streams.output.write(`${question}\n${list()}\n`);
    for (;;) {
      if (open) terminal.prompt();
      const answer = await lines.next();
      if (answer.done) {
        streams.output.write("\n");
        return interrupted ? "interrupted" : [];
      }
      const words = answer.value.trim().split(/[\s,]+/).filter(Boolean);
      if (!words.length) return CLIENT_IDS.filter((id) => marked.has(id));
      const numbers = words.map((word) => (/^\d+$/.test(word) ? Number(word) : 0));
      if (numbers.some((number) => number < 1 || number > CLIENT_IDS.length)) {
        streams.output.write(`Enter numbers from 1 to ${CLIENT_IDS.length}.\n`);
        continue;
      }
      for (const number of numbers) {
        const id = CLIENT_IDS[number - 1]!;
        if (marked.has(id)) marked.delete(id);
        else marked.add(id);
      }
      streams.output.write(`${list()}\n`);
    }
  } finally {
    terminal.close();
  }
}

const INSTALL_TEXT: Record<Exclude<InstallOutcome, "failed">, (result: InstallResult) => string> = {
  added: (result) => `Added Secstant to ${result.name}.${result.file ? ` Wrote ${result.file}.` : ""}`,
  already_configured: (result) => `Secstant is already configured in ${result.name}.`,
  not_found: (result) => `${result.name} not found (\`${CLIENT_BINARIES[result.client]}\` is not on PATH).`,
};

export function installText(results: readonly InstallResult[], launch: McpLaunch): string {
  const commands = clientCommands(launch);
  const done = new Set(results.filter((result) => result.outcome !== "not_found").map((result) => result.client));
  const setup = CLIENT_IDS.filter((id) => !done.has(id));
  const width = Math.max(...setup.map((id) => CLIENT_NAMES[id].length));
  const lines = results.flatMap((result) => (result.outcome === "failed" ? [] : [INSTALL_TEXT[result.outcome](result)]));
  const configured = results.some((result) => result.outcome === "added" || result.outcome === "already_configured");
  return [
    ...lines,
    ...(setup.length
      ? [
          ...(lines.length ? [""] : []),
          configured ? "To add Secstant to another client, run:" : "To add Secstant to a client, run:",
          "",
          ...setup.map((id) => `  ${CLIENT_NAMES[id].padEnd(width)}  ${commands[CLIENT_NAMES[id]]}`),
        ]
      : []),
    "",
    "For any other client, add to its MCP configuration:",
    "",
    `  ${JSON.stringify(mcpConfiguration(launch))}`,
  ].join("\n");
}

export function removalLine(result: RemovalResult): string | null {
  switch (result.outcome) {
    case "removed":
      return `Removed Secstant from ${result.name}.${result.file ? ` Wrote ${result.file}.` : ""}`;
    case "kept":
      return `Left the secstant server in ${result.name}. Inspect the entry before removing it manually.`;
    case "absent":
      return `No secstant server in ${result.name}.`;
    case "not_found":
      return `${result.name} not found (\`${CLIENT_BINARIES[result.client]}\` is not on PATH). To remove Secstant from it, run: ${CLIENT_BINARIES[result.client]} mcp remove secstant`;
    case "failed":
      return null;
  }
}

export function removeExecutable(): ExecutableRemoval {
  const path = installedExecutable();
  if (!path) return { path: null, removed: false };
  try {
    unlinkSync(path);
    return { path, removed: true };
  } catch (error) {
    return { path, removed: false, error: error instanceof Error ? error.message : String(error) };
  }
}
