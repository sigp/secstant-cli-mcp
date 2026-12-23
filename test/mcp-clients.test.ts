import { afterAll, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { pickClients } from "../src/service/mcp-install";

const ENTRY = resolve(import.meta.dir, "../src/index.ts");
const FAKE_CLIENT = resolve(import.meta.dir, "fixtures/mcp-client.ts");
const FAKE_TTY = resolve(import.meta.dir, "fixtures/fake-tty.ts");
const ARGS = [ENTRY, "mcp"];
const START = `${process.execPath} ${ENTRY} mcp`;
const root = mkdtempSync(join(tmpdir(), "secstant-mcp-clients-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

type Client = "claude" | "codex" | "code" | "agy";

interface Machine {
  home: string;
  bin: string;
  vscode: string;
  antigravity: string;
  calls(client: Client): string[];
  codexServers(): Record<string, unknown>;
}

function machine(clients: Client[] = []): Machine {
  const home = mkdtempSync(join(root, "home-"));
  const bin = join(home, "bin");
  mkdirSync(bin);
  const vscode =
    process.platform === "darwin" ? join(home, "Library", "Application Support", "Code", "User", "mcp.json") : join(home, ".config", "Code", "User", "mcp.json");
  writeFileSync(join(bin, "home"), home);
  writeFileSync(join(bin, "vscode-config"), vscode);
  for (const client of clients) {
    const script =
      client === "claude"
        ? [
            "#!/bin/sh",
            `echo "$*" >> "${bin}/claude.calls"`,
            `if [ "$2" = remove ]; then /bin/rm "${bin}/claude-registered"; exit $?; fi`,
            `if [ -e "${bin}/claude-registered" ]; then echo "MCP server secstant already exists in user config" >&2; exit 1; fi`,
            `: > "${bin}/claude-registered"`,
            `printf '{"mcpServers":{"secstant":{"type":"stdio","command":"%s","args":["%s","mcp"],"env":{}}}}' "${process.execPath}" "${ENTRY}" > "${home}/.claude.json"`,
            "",
          ].join("\n")
        : `#!${process.execPath}\nrequire(${JSON.stringify(FAKE_CLIENT)});\n`;
    writeFileSync(join(bin, client), script);
    chmodSync(join(bin, client), 0o755);
  }
  return {
    home,
    bin,
    vscode,
    antigravity: join(home, ".gemini", "config", "mcp_config.json"),
    calls: (client) => (existsSync(join(bin, `${client}.calls`)) ? readFileSync(join(bin, `${client}.calls`), "utf8").trim().split("\n") : []),
    codexServers: () => JSON.parse(readFileSync(join(home, ".codex", "servers.json"), "utf8")),
  };
}

function environment(host: Machine): Record<string, string> {
  return { PATH: host.bin, HOME: host.home, XDG_CONFIG_HOME: join(host.home, ".config"), SECSTANT_CREDENTIALS_STORE: "file", SECSTANT_GH_LOGIN: "off" };
}

async function secstant(host: Machine, args: string[], options: { tty?: boolean; answers?: string; cwd?: string; env?: Record<string, string> } = {}) {
  const child = Bun.spawn([process.execPath, "--no-env-file", ...(options.tty ? ["--preload", FAKE_TTY] : []), ENTRY, ...args], {
    cwd: options.cwd,
    env: { ...environment(host), ...options.env },
    stdin: options.answers === undefined ? "ignore" : new TextEncoder().encode(options.answers),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  return { stdout, stderr, exitCode, json: () => JSON.parse(stdout) };
}

function writeFile(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

function outcomes(result: { json(): any }): Record<string, string> {
  return Object.fromEntries(result.json().clients.map((entry: { client: string; outcome: string }) => [entry.client, entry.outcome]));
}

describe("choosing the MCP clients", () => {
  test("the picker marks each detected client and installs only what the person confirms", async () => {
    const host = machine(["agy"]);
    mkdirSync(join(host.home, ".codex"));
    const result = await secstant(host, ["mcp", "install"], { tty: true, answers: "\n" });
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toContain("  1. [ ] Claude Code (not detected)");
    expect(result.stderr).toContain("  2. [x] Codex\n");
    expect(result.stderr).toContain("  3. [ ] VS Code (not detected)");
    expect(result.stderr).toContain("  4. [x] Antigravity\n");
    expect(host.calls("agy")).toEqual([`mcp add secstant -- ${START}`]);
    expect(result.stdout).toContain("Codex not found (`codex` is not on PATH).");
    expect(result.stdout).toContain("Added Secstant to Antigravity.");
    expect(result.stdout).toContain(`claude mcp add --scope user secstant -- ${START}`);
  });

  test("numbers change the marks before the confirmation", async () => {
    const host = machine(["claude", "agy"]);
    const result = await secstant(host, ["mcp", "install"], { tty: true, answers: "1, 3\n9\n\n" });
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toContain("  1. [ ] Claude Code\n");
    expect(result.stderr).toContain("  3. [x] VS Code (not detected)");
    expect(result.stderr).toContain("Enter numbers from 1 to 4.");
    expect(host.calls("claude")).toEqual([]);
    expect(host.calls("agy")).toEqual([`mcp add secstant -- ${START}`]);
    expect(result.stdout).toContain("VS Code not found (`code` is not on PATH).");
  });

  test("closing the picker or unmarking every client changes nothing", async () => {
    for (const answers of ["", "1 4\n\n"]) {
      const host = machine(["claude", "agy"]);
      const result = await secstant(host, ["mcp", "install"], { tty: true, answers });
      expect(result.exitCode).toBe(0);
      expect(result.stdout).toBe("No clients chosen. Nothing was changed.\n");
      expect(host.calls("claude")).toEqual([]);
      expect(host.calls("agy")).toEqual([]);
    }
  });

  test("the picker reads its answers from the given streams", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    let shown = "";
    output.on("data", (chunk) => (shown += chunk));
    const chosen = pickClients("Add Secstant to which MCP clients?", { "claude-code": true, codex: false, vscode: true, antigravity: false }, { input, output });
    input.write("3 2\n");
    input.end("\n");
    expect(await chosen).toEqual(["claude-code", "codex"]);
    expect(shown).toContain("  2. [ ] Codex (not detected)");
    expect(shown).toContain("  2. [x] Codex (not detected)");
  });

  test("Ctrl-C in the picker exits with 130 and changes nothing", async () => {
    const host = machine(["claude", "agy"]);
    for (const command of ["install", "uninstall"]) {
      let shown = "";
      let pressed = false;
      const child = Bun.spawn([process.execPath, "--no-env-file", ENTRY, "mcp", command], {
        env: { ...environment(host), TERM: "xterm" },
        terminal: {
          data(terminal, data) {
            shown += Buffer.from(data).toString();
            if (pressed || !shown.includes("to confirm: ")) return;
            pressed = true;
            terminal.write("\x03");
          },
        },
      });
      expect(await child.exited).toBe(130);
      expect(shown).toContain("  4. [x] Antigravity");
      expect(shown).not.toContain("Added");
    }
    expect([...host.calls("claude"), ...host.calls("agy")]).toEqual([]);
  });

  test("--json never opens the picker, and neither does a terminal on standard input alone", async () => {
    const host = machine(["claude", "codex", "agy"]);
    const json = await secstant(host, ["mcp", "install", "--json"], { tty: true, answers: "" });
    expect(json.exitCode).toBe(0);
    expect(json.stderr).toBe("");
    expect(json.json().claude_code).toBe("added");
    expect(json.json()).not.toHaveProperty("clients");
    const removed = await secstant(host, ["mcp", "uninstall", "--json"], { tty: true, answers: "" });
    expect(removed.json()).toEqual({ claude_code: "removed" });
    expect([...host.calls("codex"), ...host.calls("agy")]).toEqual([]);

    for (const stream of ["stdin", "stderr"]) {
      const preload = join(host.home, `${stream}.ts`);
      writeFileSync(preload, `Object.defineProperty(process.${stream}, "isTTY", { value: true });\n`);
      const child = Bun.spawnSync([process.execPath, "--no-env-file", "--preload", preload, ENTRY, "mcp", "uninstall"], { env: environment(host), stdin: "ignore" });
      expect(child.stderr.toString()).toBe("");
      expect(child.exitCode).toBe(0);
    }
  });

  test("an empty --client is a usage error", async () => {
    const host = machine(["claude"]);
    for (const command of ["install", "uninstall"]) {
      for (const value of ["", ",", " , "]) {
        const result = await secstant(host, ["mcp", command, "--client", value, "--json"]);
        expect(result.exitCode).toBe(2);
        expect(result.json().code).toBe("invalid_argument");
      }
      expect((await secstant(host, ["mcp", command, "--all", "--client", ""])).exitCode).toBe(2);
    }
    expect(host.calls("claude")).toEqual([]);
  });

  test("--client and --all skip the picker", async () => {
    const host = machine(["claude", "codex", "agy"]);
    const named = await secstant(host, ["mcp", "install", "--client", "codex,antigravity", "--json"], { tty: true, answers: "" });
    expect(named.exitCode).toBe(0);
    expect(named.stderr).not.toContain("Add Secstant to which MCP clients?");
    expect(outcomes(named)).toEqual({ codex: "added", antigravity: "added" });
    expect(named.json().claude_code).toBeNull();
    expect(host.calls("claude")).toEqual([]);

    const all = await secstant(host, ["mcp", "install", "--all", "--json"], { tty: true, answers: "" });
    expect(outcomes(all)).toEqual({ "claude-code": "added", codex: "already_configured", vscode: "not_found", antigravity: "already_configured" });
  });

  test("unknown clients and --all with --client are usage errors", async () => {
    const host = machine(["claude"]);
    const unknown = await secstant(host, ["mcp", "install", "--client", "gemini"]);
    expect(unknown.exitCode).toBe(2);
    expect(unknown.stderr).toContain('unknown client "gemini", use one of: claude-code, codex, vscode, antigravity');
    const both = await secstant(host, ["mcp", "install", "--all", "--client", "codex"]);
    expect(both.exitCode).toBe(2);
    expect(host.calls("claude")).toEqual([]);
  });

  test("without a terminal or flags it adds Claude Code and prints the setup of the others", async () => {
    const host = machine(["claude", "codex", "code", "agy"]);
    const result = await secstant(host, ["mcp", "install"]);
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe("");
    expect(host.calls("claude")).toEqual([`mcp add --scope user secstant -- ${START}`]);
    expect([...host.calls("codex"), ...host.calls("code"), ...host.calls("agy")]).toEqual([]);
    expect(result.stdout).toContain(`codex mcp add secstant -- ${START}`);
    expect(result.stdout).toContain(`agy mcp add secstant -- ${START}`);
    expect(result.stdout).toContain(`code --add-mcp '{"name":"secstant","type":"stdio","command":"${process.execPath}","args":["${ENTRY}","mcp"]}'`);
    expect(result.stdout).not.toContain("gemini");
  });
});

describe("secstant mcp install for each client", () => {
  test("runs each client's own command, and a second run finds every entry", async () => {
    const host = machine(["claude", "codex", "code", "agy"]);
    const first = await secstant(host, ["mcp", "install", "--all", "--json"]);
    expect(first.exitCode).toBe(0);
    expect(outcomes(first)).toEqual({ "claude-code": "added", codex: "added", vscode: "added", antigravity: "added" });
    expect(host.calls("claude")).toEqual([`mcp add --scope user secstant -- ${START}`]);
    expect(host.calls("codex")).toEqual(["mcp list --json", `mcp add secstant -- ${START}`]);
    expect(host.calls("code")).toEqual([`--add-mcp ${JSON.stringify({ name: "secstant", type: "stdio", command: process.execPath, args: ARGS })}`]);
    expect(host.calls("agy")).toEqual([`mcp add secstant -- ${START}`]);
    expect(first.json().args).toEqual(ARGS);

    const second = await secstant(host, ["mcp", "install", "--all", "--json"]);
    expect(second.exitCode).toBe(0);
    expect(outcomes(second)).toEqual({ "claude-code": "already_configured", codex: "already_configured", vscode: "already_configured", antigravity: "already_configured" });
    expect(host.calls("codex")).toEqual(["mcp list --json", `mcp add secstant -- ${START}`, "mcp list --json"]);
    expect(host.calls("code")).toHaveLength(1);
    expect(host.calls("agy")).toHaveLength(1);
  });

  test("a client command that fails is reported with the command to run by hand", async () => {
    const host = machine(["codex", "agy"]);
    writeFileSync(join(host.bin, "agy.broken"), "");
    const result = await secstant(host, ["mcp", "install", "--client", "codex,antigravity"]);
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toContain("Added Secstant to Codex.");
    expect(result.stderr).toContain(`error: \`agy mcp add\` failed with exit code 5 (cannot write the configuration). Run it yourself: agy mcp add secstant -- ${START}`);
  });

  test("a missing client CLI changes nothing and prints its setup", async () => {
    const host = machine();
    const result = await secstant(host, ["mcp", "install", "--all", "--json"]);
    expect(result.exitCode).toBe(0);
    expect(outcomes(result)).toEqual({ "claude-code": "not_found", codex: "not_found", vscode: "not_found", antigravity: "not_found" });
    expect(result.json().commands.Codex).toBe(`codex mcp add secstant -- ${START}`);
    expect(result.json().commands.Antigravity).toBe(`agy mcp add secstant -- ${START}`);
    expect(existsSync(host.antigravity)).toBe(false);
    expect(existsSync(host.vscode)).toBe(false);

    const text = await secstant(host, ["mcp", "install", "--client", "codex"]);
    expect(text.stdout).toContain("Codex not found (`codex` is not on PATH).\n\nTo add Secstant to a client, run:");
    expect(text.stdout).toContain(`Codex        codex mcp add secstant -- ${START}`);
  });

  test("Antigravity without agy gets the server merged into its config file", async () => {
    const host = machine();
    const original = { theme: "dark", mcpServers: { github: { command: "/opt/github-mcp", args: ["stdio"], env: { TOKEN: "x" } } } };
    writeFile(host.antigravity, `\uFEFF${JSON.stringify(original)}`);
    const result = await secstant(host, ["mcp", "install", "--client", "antigravity", "--json"]);
    expect(result.exitCode).toBe(0);
    expect(result.json().clients).toEqual([{ client: "antigravity", name: "Antigravity", outcome: "added", file: host.antigravity }]);
    const text = readFileSync(host.antigravity, "utf8");
    expect(text.startsWith("\uFEFF{")).toBe(true);
    expect(JSON.parse(text.slice(1))).toEqual({ ...original, mcpServers: { ...original.mcpServers, secstant: { command: process.execPath, args: ARGS } } });

    const again = await secstant(host, ["mcp", "install", "--client", "antigravity", "--json"]);
    expect(outcomes(again)).toEqual({ antigravity: "already_configured" });
  });

  test("Antigravity without agy accepts an empty config file and the IDE directory alone", async () => {
    const empty = machine();
    writeFile(empty.antigravity, "");
    expect(outcomes(await secstant(empty, ["mcp", "install", "--client", "antigravity", "--json"]))).toEqual({ antigravity: "added" });
    expect(JSON.parse(readFileSync(empty.antigravity, "utf8"))).toEqual({ mcpServers: { secstant: { command: process.execPath, args: ARGS } } });

    const ide = machine();
    mkdirSync(join(ide.home, ".gemini", "antigravity"), { recursive: true });
    expect(outcomes(await secstant(ide, ["mcp", "install", "--client", "antigravity", "--json"]))).toEqual({ antigravity: "added" });
    expect(JSON.parse(readFileSync(ide.antigravity, "utf8")).mcpServers.secstant.args).toEqual(ARGS);
  });

  test("a symlinked Antigravity config file stays a symlink and its target is updated", async () => {
    const host = machine();
    const target = join(host.home, "dotfiles", "mcp_config.json");
    writeFile(target, JSON.stringify({ mcpServers: { github: { command: "/opt/gh" } } }));
    chmodSync(target, 0o640);
    mkdirSync(dirname(host.antigravity), { recursive: true });
    symlinkSync(target, host.antigravity);
    expect(outcomes(await secstant(host, ["mcp", "install", "--client", "antigravity", "--json"]))).toEqual({ antigravity: "added" });
    expect(realpathSync(host.antigravity)).toBe(realpathSync(target));
    expect(Object.keys(JSON.parse(readFileSync(target, "utf8")).mcpServers)).toEqual(["github", "secstant"]);
    expect(statSync(target).mode & 0o777).toBe(0o640);
  });

  test("a link to a file that does not exist yet is followed when its directory exists", async () => {
    for (const [client, path] of [["antigravity", (host: Machine) => host.antigravity], ["vscode", (host: Machine) => host.vscode]] as const) {
      const host = machine();
      const target = join(host.home, "dotfiles", "mcp.json");
      mkdirSync(dirname(path(host)), { recursive: true });
      symlinkSync(target, path(host));
      const refused = await secstant(host, ["mcp", "install", "--client", client, "--json"]);
      expect(refused.exitCode).toBe(1);
      expect(refused.json().error).toContain(target);
      expect(lstatSync(path(host)).isSymbolicLink()).toBe(true);
      expect(existsSync(dirname(target))).toBe(false);

      mkdirSync(dirname(target));
      expect((await secstant(host, ["mcp", "install", "--client", client])).exitCode).toBe(0);
      expect(lstatSync(path(host)).isSymbolicLink()).toBe(true);
      expect(readFileSync(target, "utf8")).toContain('"secstant"');
    }
  });

  test("a file or directory without write permission is left as it is", async () => {
    for (const locked of ["file", "directory"]) {
      const host = machine();
      writeFile(host.antigravity, "{}");
      const path = locked === "file" ? host.antigravity : dirname(host.antigravity);
      chmodSync(path, locked === "file" ? 0o444 : 0o555);
      const result = await secstant(host, ["mcp", "install", "--client", "antigravity"]);
      chmodSync(path, 0o755);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain(`Could not write the Antigravity MCP configuration ${host.antigravity}`);
      expect(readFileSync(host.antigravity, "utf8")).toBe("{}");
      expect(readdirSync(dirname(host.antigravity))).toEqual(["mcp_config.json"]);
    }
  });

  test("the file is replaced in one step, or written in place when it has another hard link", async () => {
    const host = machine();
    writeFile(host.antigravity, "{}");
    const before = statSync(host.antigravity).ino;
    expect((await secstant(host, ["mcp", "install", "--client", "antigravity"])).exitCode).toBe(0);
    expect(statSync(host.antigravity).ino).not.toBe(before);
    expect(readdirSync(dirname(host.antigravity))).toEqual(["mcp_config.json"]);

    const linked = join(host.home, "linked.json");
    linkSync(host.antigravity, linked);
    expect((await secstant(host, ["mcp", "uninstall", "--client", "antigravity"])).exitCode).toBe(0);
    expect(statSync(linked).ino).toBe(statSync(host.antigravity).ino);
    expect(JSON.parse(readFileSync(linked, "utf8"))).toEqual({ mcpServers: {} });
  });

  test("a file that is not an object, or has servers that are not one, is left as it is", async () => {
    const contents: [string, string][] = [
      ["antigravity", "[]"],
      ["antigravity", '{"mcpServers":[]}'],
      ["antigravity", '{"mcpServers":null}'],
      ["antigravity", '{"mcpServers":{},"mcpServers":{}}'],
      ["vscode", '"text"'],
      ["vscode", '{"servers":"none"}'],
      ["vscode", '{"servers":{},"servers":{}}'],
    ];
    for (const [client, content] of contents) {
      const host = machine();
      const path = client === "vscode" ? host.vscode : host.antigravity;
      writeFile(path, content);
      for (const command of ["install", "uninstall"]) {
        const result = await secstant(host, ["mcp", command, "--client", client, "--json"]);
        expect(result.exitCode).toBe(1);
        expect(result.json()).toMatchObject({ ok: false, code: `${client}_failed` });
        expect(readFileSync(path, "utf8")).toBe(content);
      }
    }
  });

  test("a pipe in place of the config file is refused without reading it", async () => {
    const host = machine();
    mkdirSync(dirname(host.antigravity), { recursive: true });
    expect(Bun.spawnSync(["mkfifo", host.antigravity]).exitCode).toBe(0);
    const result = await secstant(host, ["mcp", "install", "--client", "antigravity"]);
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain(`${host.antigravity} is not a regular file`);
    expect(lstatSync(host.antigravity).isFIFO()).toBe(true);
  }, 10_000);

  test("an unreadable Antigravity config file is left as it is", async () => {
    const host = machine(["agy"]);
    writeFile(host.antigravity, "{ not json");
    const result = await secstant(host, ["mcp", "install", "--client", "antigravity"]);
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain(`error: Could not read the Antigravity MCP configuration ${host.antigravity}`);
    expect(readFileSync(host.antigravity, "utf8")).toBe("{ not json");
    expect(host.calls("agy")).toEqual([]);
  });

  test("VS Code without code gets its mcp.json edited, with or without comments", async () => {
    const host = machine();
    writeFile(host.vscode, JSON.stringify({ servers: { other: { type: "http", url: "https://example.com/mcp" } }, inputs: [] }));
    const written = await secstant(host, ["mcp", "install", "--client", "vscode", "--json"]);
    expect(outcomes(written)).toEqual({ vscode: "added" });
    expect(JSON.parse(readFileSync(host.vscode, "utf8"))).toEqual({
      servers: { other: { type: "http", url: "https://example.com/mcp" }, secstant: { type: "stdio", command: process.execPath, args: ARGS } },
      inputs: [],
    });

    const commented = machine();
    writeFile(commented.vscode, '{\n  // my servers\n  "servers": {},\n}\n');
    const edited = await secstant(commented, ["mcp", "install", "--client", "vscode"]);
    expect(edited.exitCode).toBe(0);
    const text = readFileSync(commented.vscode, "utf8");
    expect(text.startsWith('{\n  // my servers\n  "servers": {\n    "secstant": {\n')).toBe(true);
    expect(text.endsWith("},\n}\n")).toBe(true);
    const removed = await secstant(commented, ["mcp", "uninstall", "--client", "vscode"]);
    expect(removed.stdout).toBe(`Removed Secstant from VS Code. Wrote ${commented.vscode}.\n`);
    expect(readFileSync(commented.vscode, "utf8")).toBe('{\n  // my servers\n  "servers": {\n  },\n}\n');
  });
});

describe("an existing secstant entry that starts something else", () => {
  test("is kept in every client, with an error that says how to replace it", async () => {
    const host = machine(["codex", "code", "agy"]);
    writeFile(join(host.home, ".codex", "servers.json"), JSON.stringify({ secstant: { type: "stdio", command: "/opt/other/secstant", args: ["mcp"], env: null, env_vars: [], cwd: null } }));
    writeFile(host.vscode, `// comments are fine here\n${JSON.stringify({ servers: { secstant: { type: "stdio", command: process.execPath, args: ARGS, env: { SECSTANT_SERVICE: "staging" } } } })}`);
    writeFile(host.antigravity, JSON.stringify({ mcpServers: { secstant: { command: process.execPath, args: ARGS, disabled: true } } }));
    const vscodeBefore = readFileSync(host.vscode, "utf8");
    const antigravityBefore = readFileSync(host.antigravity, "utf8");

    const result = await secstant(host, ["mcp", "install", "--client", "codex,vscode,antigravity", "--json"]);
    expect(result.exitCode).toBe(1);
    expect(outcomes(result)).toEqual({ codex: "failed", vscode: "failed", antigravity: "failed" });
    expect(result.json().clients[0].code).toBe("codex_failed");
    expect(result.json()).toMatchObject({ ok: false, code: "mcp_clients_failed" });
    expect(result.json().error).toBe(result.json().clients.map((entry: { error: string }) => entry.error).join("\n"));
    expect(result.json().commands.Codex).toContain("codex mcp add");
    expect(result.stderr).toContain("error: Kept the existing Codex configuration. To replace it, inspect it first, then run: codex mcp remove secstant");
    expect(result.stderr).toContain(`error: Kept the existing VS Code configuration. To replace it, inspect it first, then remove the secstant server from ${host.vscode}`);
    expect(result.stderr).toContain("error: Kept the existing Antigravity configuration.");
    expect(host.calls("codex")).toEqual(["mcp list --json"]);
    expect(host.calls("code")).toEqual([]);
    expect(host.calls("agy")).toEqual([]);
    expect((host.codexServers().secstant as { command: string }).command).toBe("/opt/other/secstant");
    expect(readFileSync(host.vscode, "utf8")).toBe(vscodeBefore);
    expect(readFileSync(host.antigravity, "utf8")).toBe(antigravityBefore);
  });
});

describe("an entry that differs in one setting", () => {
  const base = { command: process.execPath, args: ARGS };
  const other = "/opt/other/secstant";
  const codexBase = { type: "stdio", ...base, env: null, env_vars: [], cwd: null };
  const cases: Record<"claude-code" | "codex" | "vscode" | "antigravity", Record<string, unknown>> = {
    "claude-code": {
      command: { type: "stdio", ...base, command: other, env: {} },
      args: { type: "stdio", ...base, args: [ENTRY, "serve"], env: {} },
      "more args": { type: "stdio", ...base, args: [...ARGS, "--x"], env: {} },
      env: { type: "stdio", ...base, env: { A: "b" } },
      "extra key": { type: "stdio", ...base, env: {}, timeout: 5 },
      type: { type: "http", ...base, env: {} },
    },
    codex: {
      command: { ...codexBase, command: other },
      args: { ...codexBase, args: [ENTRY, "serve"] },
      "more args": { ...codexBase, args: [...ARGS, "--x"] },
      env: { ...codexBase, env: { A: "b" } },
      env_vars: { ...codexBase, env_vars: ["TOKEN"] },
      cwd: { ...codexBase, cwd: "/srv" },
      type: { ...codexBase, type: "streamable_http" },
    },
    vscode: {
      command: { type: "stdio", ...base, command: other },
      args: { type: "stdio", ...base, args: [ENTRY, "serve"] },
      "more args": { type: "stdio", ...base, args: [...ARGS, "--x"] },
      env: { type: "stdio", ...base, env: { A: "b" } },
      "extra key": { type: "stdio", ...base, envFile: ".env" },
      type: { type: "http", ...base },
      "not an object": "secstant",
    },
    antigravity: {
      command: { ...base, command: other },
      args: { ...base, args: [ENTRY, "serve"] },
      "more args": { ...base, args: [...ARGS, "--x"] },
      env: { ...base, env: { A: "b" } },
      "extra key": { ...base, cwd: "/srv" },
      disabled: { ...base, disabled: true },
      "not an object": "secstant",
    },
  };
  for (const [client, entries] of Object.entries(cases)) {
    test(`is a mismatch on install and kept by uninstall in ${client}`, async () => {
      for (const [difference, entry] of Object.entries(entries)) {
        const host = machine(["claude", "codex"]);
        const [path, content] =
          client === "claude-code"
            ? [join(host.home, ".claude.json"), { mcpServers: { secstant: entry } }]
            : client === "codex"
              ? [join(host.home, ".codex", "servers.json"), { secstant: entry }]
              : client === "vscode"
                ? [host.vscode, { servers: { secstant: entry } }]
                : [host.antigravity, { mcpServers: { secstant: entry } }];
        writeFile(path, JSON.stringify(content));
        writeFileSync(join(host.bin, "claude-registered"), "");
        const installed = await secstant(host, ["mcp", "install", "--client", client, "--json"]);
        expect([difference, installed.exitCode, outcomes(installed)[client]]).toEqual([difference, 1, "failed"]);
        expect(installed.json().error).toStartWith("Kept the existing");
        const removed = await secstant(host, ["mcp", "uninstall", "--client", client, "--json"]);
        expect([difference, removed.exitCode, outcomes(removed)[client]]).toEqual([difference, 0, "kept"]);
        expect(readFileSync(path, "utf8")).toBe(JSON.stringify(content));
      }
    }, 30_000);
  }
});

describe("Codex in a project with its own secstant entry", () => {
  const own = { type: "stdio", command: process.execPath, args: ARGS, env: null, env_vars: [], cwd: null };
  const another = { ...own, command: "/opt/other/secstant" };

  function withProject(entry: { command: string; args: string[] }) {
    const host = machine(["codex"]);
    const project = join(host.home, "project");
    writeFile(join(project, ".codex", "config.toml"), `[mcp_servers.secstant]\ncommand = ${JSON.stringify(entry.command)}\nargs = ${JSON.stringify(entry.args)}\n`);
    for (const name of ["tmp", "codex-home"]) mkdirSync(join(project, name));
    return { host, project };
  }

  const places: Record<string, (project: string) => { cwd?: string; env?: Record<string, string> }> = {
    "the current directory": (project) => ({ cwd: project }),
    PWD: (project) => ({ env: { PWD: project } }),
    TMPDIR: (project) => ({ env: { TMPDIR: join(project, "tmp") } }),
    CODEX_HOME: (project) => ({ env: { CODEX_HOME: join(project, "codex-home") } }),
  };
  for (const [place, options] of Object.entries(places)) {
    test(`only the user's entry counts with ${place} inside the project`, async () => {
      for (const [mine, theirs, command, outcome] of [
        [another, own, "uninstall", "kept"],
        [undefined, another, "install", "added"],
      ] as const) {
        const { host, project } = withProject(theirs);
        const chosen = { cwd: host.home, ...options(project) };
        const servers = join(chosen.env?.CODEX_HOME ?? join(host.home, ".codex"), "servers.json");
        writeFile(servers, JSON.stringify(mine ? { secstant: mine } : {}));
        const result = await secstant(host, ["mcp", command, "--client", "codex", "--json"], chosen);
        expect(outcomes(result)).toEqual({ codex: outcome });
        expect(JSON.parse(readFileSync(servers, "utf8"))).toEqual({ secstant: mine ?? own });
      }
    });
  }

  test("codex runs when the current directory was deleted", async () => {
    const host = machine(["codex"]);
    for (const [command, outcome] of [["install", "added"], ["uninstall", "removed"]]) {
      const gone = mkdtempSync(join(host.home, "gone-"));
      const child = Bun.spawnSync(
        ["/bin/sh", "-c", 'cd "$1" && /bin/rmdir "$1" && shift && exec "$@"', "sh", gone, process.execPath, "--no-env-file", ENTRY, "mcp", command!, "--client", "codex", "--json"],
        { env: environment(host) },
      );
      expect(existsSync(gone)).toBe(false);
      expect(child.stderr.toString()).not.toContain("ENOENT");
      expect(JSON.parse(child.stdout.toString()).clients[0].outcome).toBe(outcome);
    }
  });

  test("codex runs in the root directory, with a relative CODEX_HOME resolved", async () => {
    const { host, project } = withProject(another);
    const added = await secstant(host, ["mcp", "install", "--client", "codex", "--json"], { cwd: project, env: { CODEX_HOME: "codex-home" } });
    expect(outcomes(added)).toEqual({ codex: "added" });
    await secstant(host, ["mcp", "uninstall", "--client", "codex"], { cwd: project });
    const custom = `/ / ${realpathSync(join(project, "codex-home"))}`;
    expect(readFileSync(join(host.bin, "codex.cwds"), "utf8").trim().split("\n")).toEqual([custom, custom, "/ / -"]);
  });
});

describe("a disabled Codex entry", () => {
  test("is kept by install and uninstall", async () => {
    const host = machine(["codex"]);
    const entry = { enabled: false, type: "stdio", command: process.execPath, args: ARGS, env: null, env_vars: [], cwd: null };
    writeFile(join(host.home, ".codex", "servers.json"), JSON.stringify({ secstant: entry }));
    expect(outcomes(await secstant(host, ["mcp", "install", "--client", "codex", "--json"]))).toEqual({ codex: "failed" });
    expect(outcomes(await secstant(host, ["mcp", "uninstall", "--client", "codex", "--json"]))).toEqual({ codex: "kept" });
    expect(host.calls("codex")).toEqual(["mcp list --json", "mcp list --json"]);
  });
});

describe("secstant mcp uninstall for each client", () => {
  test("VS Code has its file edited even when code is on PATH", async () => {
    const host = machine(["code"]);
    expect((await secstant(host, ["mcp", "install", "--client", "vscode"])).exitCode).toBe(0);
    const before = host.calls("code");
    const result = await secstant(host, ["mcp", "uninstall", "--client", "vscode", "--json"]);
    expect(outcomes(result)).toEqual({ vscode: "removed" });
    expect(host.calls("code")).toEqual(before);
    expect(JSON.parse(readFileSync(host.vscode, "utf8"))).toEqual({ servers: {}, inputs: [] });
  });

  test("without a terminal or flags it changes Claude Code only", async () => {
    const host = machine(["claude", "agy"]);
    expect((await secstant(host, ["mcp", "install", "--client", "claude-code,antigravity"])).exitCode).toBe(0);
    const result = await secstant(host, ["mcp", "uninstall", "--json"]);
    expect(result.json()).toEqual({ claude_code: "removed" });
    expect(JSON.parse(readFileSync(host.antigravity, "utf8")).mcpServers.secstant.args).toEqual(ARGS);
  });

  test("removes the entry that starts this executable from every client", async () => {
    const host = machine(["claude", "codex", "agy"]);
    expect((await secstant(host, ["mcp", "install", "--client", "claude-code,codex,antigravity"])).exitCode).toBe(0);
    writeFile(host.vscode, JSON.stringify({ servers: { secstant: { type: "stdio", command: process.execPath, args: ARGS }, other: { type: "http", url: "https://example.com" } } }));

    const result = await secstant(host, ["mcp", "uninstall", "--all", "--json"]);
    expect(result.exitCode).toBe(0);
    expect(outcomes(result)).toEqual({ "claude-code": "removed", codex: "removed", vscode: "removed", antigravity: "removed" });
    expect(host.calls("claude").at(-1)).toBe("mcp remove --scope user secstant");
    expect(host.calls("codex").at(-1)).toBe("mcp remove secstant");
    expect(host.calls("agy").at(-1)).toBe("mcp remove secstant");
    expect(JSON.parse(readFileSync(host.vscode, "utf8"))).toEqual({ servers: { other: { type: "http", url: "https://example.com" } } });
    expect(host.codexServers()).toEqual({});
  });

  test("Antigravity without agy has the entry removed from its file, and other entries stay", async () => {
    const host = machine();
    writeFile(host.antigravity, `\uFEFF${JSON.stringify({ theme: "dark", mcpServers: { secstant: { command: process.execPath, args: ARGS, disabled: false }, github: { command: "/opt/gh" } } })}`);
    const result = await secstant(host, ["mcp", "uninstall", "--client", "antigravity"]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe(`Removed Secstant from Antigravity. Wrote ${host.antigravity}.\n`);
    expect(readFileSync(host.antigravity, "utf8")).toBe('\uFEFF{"theme":"dark","mcpServers":{"github":{"command":"/opt/gh"}}}');
  });

  test("keeps entries with other settings and clients without their CLI, and edits a commented file", async () => {
    const host = machine(["codex", "agy"]);
    writeFile(join(host.home, ".codex", "servers.json"), JSON.stringify({ secstant: { type: "stdio", command: process.execPath, args: ARGS, env: { A: "b" }, env_vars: [], cwd: null } }));
    const commented = `{\n  // mine\n  "servers": { "secstant": { "type": "stdio", "command": ${JSON.stringify(process.execPath)}, "args": ${JSON.stringify(ARGS)} } },\n}\n`;
    writeFile(host.vscode, commented);
    writeFile(host.antigravity, JSON.stringify({ mcpServers: { secstant: { command: "/opt/other", args: ["mcp"] } } }));

    const result = await secstant(host, ["mcp", "uninstall", "--all"]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain("Left the secstant server in Codex. Inspect the entry before removing it manually.");
    expect(result.stdout).toContain(`Removed Secstant from VS Code. Wrote ${host.vscode}.`);
    expect(result.stdout).toContain("Left the secstant server in Antigravity.");
    expect(host.calls("codex")).toEqual(["mcp list --json"]);
    expect(host.calls("agy")).toEqual([]);
    expect(readFileSync(host.vscode, "utf8")).toBe("{\n  // mine\n  \"servers\": {  },\n}\n");

    const noCli = machine();
    mkdirSync(join(noCli.home, ".codex"));
    const missing = await secstant(noCli, ["mcp", "uninstall", "--client", "codex"]);
    expect(missing.stdout).toBe("Codex not found (`codex` is not on PATH). To remove Secstant from it, run: codex mcp remove secstant\n");
  });

  test("the picker chooses the clients to remove Secstant from", async () => {
    const host = machine(["claude", "agy"]);
    expect((await secstant(host, ["mcp", "install", "--client", "claude-code,antigravity"])).exitCode).toBe(0);
    const result = await secstant(host, ["mcp", "uninstall"], { tty: true, answers: "1\n\n" });
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toContain("Remove Secstant from which MCP clients?");
    expect(result.stdout).toBe("Removed Secstant from Antigravity.\n");
    expect(host.calls("claude")).toEqual([`mcp add --scope user secstant -- ${START}`]);
  });

  test("secstant uninstall removes Secstant from every client", async () => {
    const host = machine(["claude", "codex", "agy"]);
    expect((await secstant(host, ["mcp", "install", "--client", "claude-code,codex,antigravity"])).exitCode).toBe(0);
    const result = await secstant(host, ["uninstall", "--json"]);
    expect(result.exitCode).toBe(0);
    expect(result.json().claude_code).toBe("removed");
    expect(outcomes(result)).toEqual({ "claude-code": "removed", codex: "removed", vscode: "absent", antigravity: "removed" });
    expect(JSON.parse(readFileSync(host.antigravity, "utf8")).mcpServers).toEqual({});
  });

  test("secstant uninstall warns about a client it cannot change and still succeeds", async () => {
    const host = machine(["claude", "codex", "agy"]);
    writeFileSync(join(host.bin, "codex.broken"), "");
    writeFile(host.antigravity, "{ not json");
    const config = join(host.home, ".config", "secstant");
    mkdirSync(config, { recursive: true });
    const result = await secstant(host, ["uninstall", "--json"]);
    expect(result.exitCode).toBe(0);
    expect(existsSync(config)).toBe(false);
    expect(outcomes(result)).toEqual({ "claude-code": "absent", codex: "failed", vscode: "absent", antigravity: "failed" });
    expect(result.stderr).toContain("warning: Could not remove Secstant from Codex. `codex mcp list` failed with exit code 5 (cannot write the configuration). To remove it yourself, run: codex mcp remove secstant\n");
    expect(result.stderr).toContain("warning: Could not remove Secstant from Antigravity.");
    expect(result.stderr).toContain(`To remove it yourself, delete the secstant server from ${host.antigravity}\n`);
    expect(result.stderr + result.stdout).not.toContain("Nothing was changed");
    expect(result.json()).not.toHaveProperty("ok");
  });
});
