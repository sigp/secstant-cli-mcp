import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, unlinkSync } from "node:fs";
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
  removed: boolean | "scheduled";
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

function quoted(value: string, platform: NodeJS.Platform): string {
  if (platform === "win32") return /^[A-Za-z0-9_\\/.:-]+$/.test(value) ? value : `'${value.replace(/'/g, "''")}'`;
  return /^[A-Za-z0-9_/.:@%+=,-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`;
}

function commandLine(words: readonly string[], platform: NodeJS.Platform): string {
  return words.map((word) => quoted(word, platform)).join(" ");
}

function claudeCodeArguments(launch: McpLaunch): string[] {
  return ["mcp", "add", "--scope", "user", SERVER_NAME, "--", launch.command, ...launch.args];
}

export function mcpConfiguration(launch: McpLaunch): { mcpServers: Record<string, McpLaunch> } {
  return { mcpServers: { [SERVER_NAME]: { command: launch.command, args: launch.args } } };
}

export function clientCommands(launch: McpLaunch, platform: NodeJS.Platform = process.platform): Record<string, string> {
  const start = [launch.command, ...launch.args];
  const commands: Record<string, string> = {
    "Claude Code": commandLine(["claude", ...claudeCodeArguments(launch)], platform),
    Codex: commandLine(["codex", "mcp", "add", SERVER_NAME, "--", ...start], platform),
    "Gemini CLI": commandLine(["gemini", "mcp", "add", "--scope", "user", SERVER_NAME, ...start], platform),
  };
  if (platform !== "win32") {
    commands["VS Code"] = commandLine(["code", "--add-mcp", JSON.stringify({ name: SERVER_NAME, type: "stdio", ...launch })], platform);
  }
  return commands;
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
    `\`claude mcp add\` failed${first.exitCode === null ? "" : ` with exit code ${first.exitCode}`}${first.output ? ` (${first.output})` : ""}. Run it yourself: ${commandLine(["claude", ...add], process.platform)}`,
  );
}

const OUTCOME_TEXT: Record<ClaudeCodeOutcome, string> = {
  added: "Added Secstant to Claude Code.",
  already_configured: "Secstant is already configured in Claude Code.",
  not_found: "Claude Code not found (`claude` is not on PATH).",
};

export function installText(outcome: ClaudeCodeOutcome, launch: McpLaunch, platform: NodeJS.Platform = process.platform): string {
  const commands = Object.entries(clientCommands(launch, platform)).filter(([client]) => outcome === "not_found" || client !== "Claude Code");
  const width = Math.max(...commands.map(([client]) => client.length));
  return [
    OUTCOME_TEXT[outcome],
    "",
    outcome === "not_found" ? "To add Secstant to a client, run:" : "To add Secstant to another client, run:",
    "",
    ...commands.map(([client, command]) => `  ${client.padEnd(width)}  ${command}`),
    "",
    ...(platform === "win32" ? [
      "In VS Code, open your user mcp.json and add Secstant to servers:",
      `  ${JSON.stringify({ servers: { secstant: { type: "stdio", ...launch } } })}`,
      "",
    ] : []),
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

export const windowsCleanupScript = `
  param([int]$TimeoutMs = 300000)
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $delayMs = 1000
  while ($true) {
    try {
      [IO.File]::Delete($env:SECSTANT_RETIRED_EXECUTABLE)
      exit 0
    } catch {
      $code = $_.Exception.GetBaseException().HResult -band 0xffff
      # Windows can report access denied (5), sharing violation (32), or lock violation (33) for an in-use image.
      if ($code -notin 5, 32, 33) { exit 1 }
    }
    $remainingMs = $TimeoutMs - $clock.ElapsedMilliseconds
    if ($remainingMs -le 0) { exit 2 }
    Start-Sleep -Milliseconds ([Math]::Min([long]$delayMs, $remainingMs))
    $delayMs = [Math]::Min(30000, $delayMs * 2)
  }
`;

export function deleteWhenReleased(path: string): boolean {
  // The path stays literal even when the install directory contains shell characters.
  const command = Buffer.from(windowsCleanupScript, "utf16le").toString("base64");
  // Wait for cmd to launch a separate PowerShell host. The CLI can then exit
  // while the helper waits for other processes to release the old file.
  const start = `"start "" /min "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ${command}"`;
  const result = spawnSync("cmd.exe", ["/d", "/v:off", "/s", "/c", start], {
    windowsVerbatimArguments: true,
    env: { ...process.env, SECSTANT_RETIRED_EXECUTABLE: path },
    stdio: "ignore",
    windowsHide: true,
  });
  return result.status === 0;
}

export function removeExecutable(): ExecutableRemoval {
  const path = installedExecutable();
  if (!path) return { path: null, removed: false };
  try {
    if (process.platform !== "win32") {
      unlinkSync(path);
      return { path, removed: true };
    }
    const retired = `${path}.${randomUUID()}.old`;
    renameSync(path, retired);
    if (!deleteWhenReleased(retired)) {
      return { path: retired, removed: false, error: "Windows cleanup could not start" };
    }
    return { path, removed: "scheduled" };
  } catch (error) {
    return { path, removed: false, error: error instanceof Error ? error.message : String(error) };
  }
}
