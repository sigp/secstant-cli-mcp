import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { clientCommands, installText } from "../src/service/mcp-install";

const ENTRY = resolve(import.meta.dir, "../src/index.ts");
const START = `${process.execPath} ${ENTRY} mcp`;
const ADD = `mcp add --scope user secstant -- ${START}`;
const root = mkdtempSync(join(tmpdir(), "secstant-mcp-install-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

function fakeClaudeCode(options: { registered?: boolean; broken?: boolean; starts?: string; args?: string[]; env?: Record<string, string> } = {}): { bin: string; calls: () => string[] } {
  const bin = mkdtempSync(join(root, "bin-"));
  if (options.registered) {
    writeFileSync(join(bin, "registered"), "");
    const entry = { type: "stdio", command: options.starts ?? process.execPath, args: options.args ?? [ENTRY, "mcp"], env: options.env ?? {} };
    writeFileSync(join(bin, ".claude.json"), JSON.stringify({ mcpServers: { secstant: entry } }));
  }
  writeFileSync(
    join(bin, "claude"),
    [
      "#!/bin/sh",
      `echo "$*" >> "${bin}/calls"`,
      options.broken ? 'echo "no configuration directory" >&2; exit 7' : "",
      `if [ "$2" = remove ]; then /bin/rm "${bin}/registered"; exit $?; fi`,
      `if [ -e "${bin}/registered" ]; then echo "MCP server secstant already exists in user config" >&2; exit 1; fi`,
      `: > "${bin}/registered"`,
      "",
    ].join("\n"),
  );
  chmodSync(join(bin, "claude"), 0o755);
  return { bin, calls: () => (existsSync(join(bin, "calls")) ? readFileSync(join(bin, "calls"), "utf-8").trim().split("\n") : []) };
}

async function secstant(path: string, args: string[], configHome = root) {
  const child = Bun.spawn([process.execPath, "--no-env-file", ENTRY, ...args], {
    env: { PATH: path, CLAUDE_CONFIG_DIR: path, HOME: root, XDG_CONFIG_HOME: configHome, SECSTANT_CREDENTIALS_STORE: "file", SECSTANT_GH_LOGIN: "off" },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  return { stdout, stderr, exitCode };
}

function install(path: string, args: string[] = []) {
  return secstant(path, ["mcp", "install", ...args]);
}

function signedInConfig(): { home: string; directory: string } {
  const home = mkdtempSync(join(root, "config-"));
  const directory = join(home, "secstant");
  mkdirSync(directory);
  const signIn = {
    clientId: "client_1",
    apiUrl: "https://api.workos.example",
    organizationId: null,
    user: { id: "user_1", email: "ada@example.com", name: "Ada" },
    tokens: "file",
    accessToken: "not-a-session-token",
    refreshToken: "refresh",
  };
  writeFileSync(join(directory, "credentials.json"), JSON.stringify({ version: 2, service: "https://scan.example.com", servers: { "https://scan.example.com": signIn } }));
  writeFileSync(join(directory, "jobs.json"), "{}");
  return { home, directory };
}

describe("secstant mcp install", () => {
  test("adds this executable to Claude Code and prints the commands of the other clients", async () => {
    const claude = fakeClaudeCode();
    const result = await install(claude.bin);
    expect(result.stderr).toBe("");
    expect(result.exitCode).toBe(0);
    expect(claude.calls()).toEqual([ADD]);
    expect(result.stdout).toContain("Added Secstant to Claude Code");
    expect(result.stdout).toContain(`codex mcp add secstant -- ${START}`);
    expect(result.stdout).toContain(`"mcpServers":{"secstant":{"command":"${process.execPath}","args":["${ENTRY}","mcp"]}}`);
    expect(result.stdout).not.toContain("claude mcp add");
  });

  test("install is idempotent for a matching entry", async () => {
    const claude = fakeClaudeCode({ registered: true });
    const result = await install(claude.bin, ["--json"]);
    expect(result.exitCode).toBe(0);
    expect(JSON.parse(result.stdout).claude_code).toBe("already_configured");
    expect(claude.calls()).toEqual([ADD]);
  });

  test("recognizes and removes an owned legacy registration", async () => {
    const claude = fakeClaudeCode({ registered: true });
    renameSync(join(claude.bin, ".claude.json"), join(claude.bin, ".config.json"));
    const added = await install(claude.bin, ["--json"]);
    expect(JSON.parse(added.stdout).claude_code).toBe("already_configured");
    const removed = await secstant(claude.bin, ["mcp", "uninstall", "--json"]);
    expect(JSON.parse(removed.stdout).claude_code).toBe("removed");
    expect(claude.calls()).toEqual([ADD, "mcp remove --scope user secstant"]);
  });

  test("a failed add leaves a custom registration available", async () => {
    const claude = fakeClaudeCode({ registered: true, args: ["other-adapter.ts", "mcp"] });
    const result = await install(claude.bin);
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toBe("");
    expect(claude.calls()).toEqual([ADD]);
    expect(existsSync(join(claude.bin, "registered"))).toBe(true);
  });

  test("without Claude Code it changes nothing and prints the command for it too", async () => {
    const empty = mkdtempSync(join(root, "bin-"));
    const result = await install(empty, ["--json"]);
    expect(result.exitCode).toBe(0);
    const output = JSON.parse(result.stdout);
    expect(output.claude_code).toBe("not_found");
    expect(output.commands["Claude Code"]).toBe(`claude ${ADD}`);
    expect(output.configuration.mcpServers.secstant).toEqual({ command: process.execPath, args: [ENTRY, "mcp"] });
  });

  test("--json reports a failure as ok, error and code alone, and success without a client list", async () => {
    const kept = await install(fakeClaudeCode({ registered: true, args: ["other-adapter.ts", "mcp"] }).bin, ["--json"]);
    expect(kept.exitCode).toBe(1);
    expect(JSON.parse(kept.stdout)).toEqual({
      ok: false,
      error: "Kept the existing Claude Code configuration. To replace it, inspect it first, then run: claude mcp remove --scope user secstant",
      code: "claude_code_failed",
    });
    const broken = await install(fakeClaudeCode({ broken: true }).bin, ["--json"]);
    expect(JSON.parse(broken.stdout)).toEqual({
      ok: false,
      error: `\`claude mcp add\` failed with exit code 7 (no configuration directory). Run it yourself: claude ${ADD}`,
      code: "claude_code_failed",
    });
    const added = await install(fakeClaudeCode().bin, ["--json"]);
    expect(Object.keys(JSON.parse(added.stdout))).toEqual(["claude_code", "command", "args", "commands", "configuration"]);
  });

  test("a Claude Code that refuses reports its output and the command to run by hand", async () => {
    const claude = fakeClaudeCode({ broken: true });
    const result = await install(claude.bin);
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toBe("");
    expect(result.stderr).toContain("exit code 7 (no configuration directory)");
    expect(result.stderr).toContain(`Run it yourself: claude ${ADD}`);
  });
});

describe("the commands printed for MCP clients", () => {
  test("quote a path with a space or a quote for the shell", () => {
    const commands = clientCommands({ command: "/Users/Ada Lovelace/.local/bin/secstant", args: ["mcp"] });
    expect(commands.Antigravity).toBe("agy mcp add secstant -- '/Users/Ada Lovelace/.local/bin/secstant' mcp");
    expect(commands["VS Code"]).toBe(
      `code --add-mcp '{"name":"secstant","type":"stdio","command":"/Users/Ada Lovelace/.local/bin/secstant","args":["mcp"]}'`,
    );
    expect(clientCommands({ command: "/opt/Ada's $tools/secstant", args: ["mcp"] }).Codex).toBe(`codex mcp add secstant -- '/opt/Ada'\\''s $tools/secstant' mcp`);
  });

  test("leave out Claude Code once it was added", () => {
    const text = installText([{ client: "claude-code", name: "Claude Code", outcome: "added" }], { command: "/usr/local/bin/secstant", args: ["mcp"] });
    expect(text).not.toContain("claude mcp add");
    expect(text).toContain("codex mcp add secstant -- /usr/local/bin/secstant mcp");
  });
});

describe("secstant mcp uninstall", () => {
  test("removes the server that starts this executable and nothing else", async () => {
    const claude = fakeClaudeCode({ registered: true, starts: process.execPath });
    const config = signedInConfig();
    const result = await secstant(claude.bin, ["mcp", "uninstall"], config.home);
    expect(result.stderr).toBe("");
    expect(result.exitCode).toBe(0);
    expect(claude.calls()).toEqual(["mcp remove --scope user secstant"]);
    expect(result.stdout).toBe("Removed Secstant from Claude Code.\n");
    expect(existsSync(join(config.directory, "credentials.json"))).toBe(true);
  });

  test("uses only the active legacy file when the modern file also has an entry", async () => {
    for (const [content, outcome] of [
      ['{"mcpServers":{"secstant":{"command":"custom"}}}', "kept"],
      ["{}", "absent"],
      ["invalid json", "kept"],
    ]) {
      const claude = fakeClaudeCode({ registered: true });
      writeFileSync(join(claude.bin, ".config.json"), content);
      const result = await secstant(claude.bin, ["mcp", "uninstall", "--json"]);
      expect(JSON.parse(result.stdout).claude_code).toBe(outcome);
      expect(claude.calls()).toEqual([]);
    }
  });

  test("uninstall recognizes ownership in a legacy config with a UTF-8 BOM", async () => {
    for (const owned of [true, false]) {
      const claude = fakeClaudeCode({ registered: true, env: owned ? {} : { SECSTANT_SERVICE: "custom" } });
      const legacy = join(claude.bin, ".config.json");
      renameSync(join(claude.bin, ".claude.json"), legacy);
      const content = "\uFEFF" + readFileSync(legacy, "utf8");
      writeFileSync(legacy, content);

      const result = await secstant(claude.bin, ["uninstall", "--json"], mkdtempSync(join(root, "config-")));
      expect(result.exitCode).toBe(0);
      expect(JSON.parse(result.stdout).claude_code).toBe(owned ? "removed" : "kept");
      expect(claude.calls()).toEqual(owned ? ["mcp remove --scope user secstant"] : []);
      expect(existsSync(join(claude.bin, "registered"))).toBe(!owned);
      if (!owned) expect(readFileSync(legacy, "utf8")).toBe(content);
    }
  });

  test("keeps registrations with another argument vector or custom environment", async () => {
    for (const options of [{ args: [ENTRY + " mcp"] }, { args: ["other.ts", "mcp"] }, { env: { SECSTANT_SERVICE: "custom" } }]) {
      const claude = fakeClaudeCode({ registered: true, ...options });
      const result = await secstant(claude.bin, ["mcp", "uninstall", "--json"]);
      expect(JSON.parse(result.stdout).claude_code).toBe("kept");
      expect(claude.calls()).toEqual([]);
    }
  });

  test("leaves a server that starts another executable, and reports when there is none", async () => {
    const other = fakeClaudeCode({ registered: true, starts: "/opt/other/secstant" });
    const kept = await secstant(other.bin, ["mcp", "uninstall", "--json"]);
    expect(JSON.parse(kept.stdout)).toEqual({ claude_code: "kept" });
    expect(other.calls()).toEqual([]);

    const none = await secstant(fakeClaudeCode().bin, ["mcp", "uninstall"]);
    expect(none.exitCode).toBe(0);
    expect(none.stdout).toBe("No secstant server in Claude Code.\n");
  });
});

describe("secstant uninstall", () => {
  test("signs out, removes the server it added to Claude Code and deletes the config directory", async () => {
    const claude = fakeClaudeCode({ registered: true, starts: process.execPath });
    const config = signedInConfig();
    const result = await secstant(claude.bin, ["uninstall"], config.home);
    expect(result.stderr).toBe("");
    expect(result.exitCode).toBe(0);
    expect(claude.calls()).toEqual(["mcp remove --scope user secstant"]);
    expect(result.stdout).toContain("Signed out of https://scan.example.com.");
    expect(result.stdout).toContain("Removed Secstant from Claude Code.");
    expect(result.stdout).toContain(`Removed ${config.directory}`);
    expect(existsSync(config.directory)).toBe(false);
  });

  test("uninstall and update preserve a versioned Bun runtime", async () => {
    const directory = mkdtempSync(join(root, "versioned-"));
    const runtime = join(directory, "bun-1.4.4");
    copyFileSync(process.execPath, runtime);
    const env = { PATH: directory, HOME: directory, XDG_CONFIG_HOME: directory };
    const update = Bun.spawnSync([runtime, ENTRY, "update", "--json"], { env });
    expect(JSON.parse(update.stdout.toString()).code).toBe("not_installed");
    const uninstall = Bun.spawnSync([runtime, ENTRY, "uninstall", "--json"], { env });
    expect(JSON.parse(uninstall.stdout.toString()).executable).toBeNull();
    expect(existsSync(runtime)).toBe(true);
  });

  test("run from source it deletes neither the runtime nor the source", async () => {
    const empty = mkdtempSync(join(root, "bin-"));
    const result = await secstant(empty, ["uninstall", "--json"], mkdtempSync(join(root, "config-")));
    expect(result.exitCode).toBe(0);
    const { clients, ...rest } = JSON.parse(result.stdout);
    expect(clients.map((client: { outcome: string }) => client.outcome)).toEqual(["absent", "absent", "absent", "absent"]);
    expect(rest).toEqual({ signed_out: [], claude_code: "absent", config_directory: null, executable: null, executable_removed: false });
    expect(existsSync(process.execPath)).toBe(true);
    expect(existsSync(ENTRY)).toBe(true);
  });

  test("leaves a Claude Code server that starts another executable", async () => {
    const claude = fakeClaudeCode({ registered: true, starts: "/opt/other/secstant" });
    const result = await secstant(claude.bin, ["uninstall"], mkdtempSync(join(root, "config-")));
    expect(result.exitCode).toBe(0);
    expect(claude.calls()).toEqual([]);
    expect(result.stdout).toContain("Left the secstant server in Claude Code");
  });
});
