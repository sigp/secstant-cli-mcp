import { readFileSync, unlinkSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { ToolError } from "../kernel/errors";

const SERVER_NAME = "secstant";

export interface McpLaunch {
  command: string;
  args: string[];
}

export type ClaudeCodeOutcome = "added" | "already_configured" | "not_found";
export type ClaudeCodeRemoval = "removed" | "kept" | "absent";

export interface ExecutableRemoval {
  path: string | null;
  removed: boolean;
  error?: string;
}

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

function claudeCodeArguments(launch: McpLaunch): string[] {
  return ["mcp", "add", "--scope", "user", SERVER_NAME, "--", launch.command, ...launch.args];
}

export function mcpConfiguration(launch: McpLaunch): { mcpServers: Record<string, McpLaunch> } {
  return { mcpServers: { [SERVER_NAME]: { command: launch.command, args: launch.args } } };
}

export function clientCommands(launch: McpLaunch): Record<string, string> {
  const start = [launch.command, ...launch.args];
  return {
    "Claude Code": commandLine(["claude", ...claudeCodeArguments(launch)]),
    Codex: commandLine(["codex", "mcp", "add", SERVER_NAME, "--", ...start]),
    "Gemini CLI": commandLine(["gemini", "mcp", "add", "--scope", "user", SERVER_NAME, ...start]),
    "VS Code": commandLine(["code", "--add-mcp", JSON.stringify({ name: SERVER_NAME, type: "stdio", ...launch })]),
  };
}

function run(claude: string, args: string[]): { success: boolean; exitCode: number | null; output: string } {
  try {
    const result = Bun.spawnSync([claude, ...args], { stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    return { success: result.success, exitCode: result.exitCode, output: `${result.stdout.toString()}${result.stderr.toString()}`.trim() };
  } catch (error) {
    return { success: false, exitCode: null, output: error instanceof Error ? error.message : String(error) };
  }
}

// Read the user-scope entry. Claude's human-readable "mcp get" output flattens
// the argument array and can describe a project entry with the same name.
function userRegistration(launch: McpLaunch): "matches" | "absent" | "keep" {
  const configDir = process.env.CLAUDE_CONFIG_DIR;
  // Claude uses the legacy file whenever it exists, even if it has no servers.
  const paths = [join(configDir || join(homedir(), ".claude"), ".config.json"), join(configDir || homedir(), ".claude.json")];
  for (const path of paths) {
    try {
      const entry = JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, "")).mcpServers?.[SERVER_NAME];
      if (entry === undefined) return "absent";
      const matches = entry.type === "stdio" && entry.command === launch.command &&
        Array.isArray(entry.args) && entry.args.length === launch.args.length &&
        launch.args.every((arg, index) => arg === entry.args[index]) &&
        Object.keys(entry.env ?? {}).length === 0 &&
        Object.keys(entry).every((key) => ["type", "command", "args", "env"].includes(key));
      return matches ? "matches" : "keep";
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") return "keep";
    }
  }
  return "absent";
}

export function addToClaudeCode(launch: McpLaunch): ClaudeCodeOutcome {
  const claude = Bun.which("claude");
  if (!claude) return "not_found";
  const add = claudeCodeArguments(launch);
  const first = run(claude, add);
  if (first.success) return "added";
  const existing = userRegistration(launch);
  if (existing === "matches") return "already_configured";
  if (existing === "keep") {
    throw new ToolError("claude_code_failed", "Kept the existing Claude Code configuration. To replace it, inspect it first, then run: claude mcp remove --scope user secstant");
  }
  throw new ToolError(
    "claude_code_failed",
    `\`claude mcp add\` failed${first.exitCode === null ? "" : ` with exit code ${first.exitCode}`}${first.output ? ` (${first.output})` : ""}. Run it yourself: ${commandLine(["claude", ...add])}`,
  );
}

const OUTCOME_TEXT: Record<ClaudeCodeOutcome, string> = {
  added: "Added Secstant to Claude Code.",
  already_configured: "Secstant is already configured in Claude Code.",
  not_found: "Claude Code not found (`claude` is not on PATH).",
};

export function installText(outcome: ClaudeCodeOutcome, launch: McpLaunch): string {
  const commands = Object.entries(clientCommands(launch)).filter(([client]) => outcome === "not_found" || client !== "Claude Code");
  const width = Math.max(...commands.map(([client]) => client.length));
  return [
    OUTCOME_TEXT[outcome],
    "",
    outcome === "not_found" ? "To add Secstant to a client, run:" : "To add Secstant to another client, run:",
    "",
    ...commands.map(([client, command]) => `  ${client.padEnd(width)}  ${command}`),
    "",
    "For any other client, add to its MCP configuration:",
    "",
    `  ${JSON.stringify(mcpConfiguration(launch))}`,
  ].join("\n");
}

export function removeFromClaudeCode(launch: McpLaunch): ClaudeCodeRemoval {
  const claude = Bun.which("claude");
  if (!claude) return "absent";
  const existing = userRegistration(launch);
  if (existing === "absent") return "absent";
  if (existing === "keep") return "kept";
  return run(claude, ["mcp", "remove", "--scope", "user", SERVER_NAME]).success ? "removed" : "kept";
}

export const REMOVAL_TEXT: Record<ClaudeCodeRemoval, string> = {
  removed: "Removed Secstant from Claude Code.",
  kept: "Left the secstant server in Claude Code. Inspect the entry before removing it manually.",
  absent: "No secstant server in Claude Code.",
};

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
