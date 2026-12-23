// A fake Codex, VS Code or Antigravity CLI. Like the real ones, an add replaces an existing entry,
// and the Codex list merges the project it runs in while add and remove change the user's file.
import { appendFileSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

const binary = basename(process.argv[1]!);
const args = process.argv.slice(2);
const bin = dirname(process.argv[1]!);
const home = readFileSync(join(bin, "home"), "utf8");
appendFileSync(join(bin, `${binary}.calls`), `${args.join(" ")}\n`);
if (binary === "codex") appendFileSync(join(bin, "codex.cwds"), `${process.cwd()} ${process.env.PWD} ${process.env.CODEX_HOME ?? "-"}\n`);
if (existsSync(join(bin, `${binary}.broken`))) {
  process.stderr.write("cannot write the configuration\n");
  process.exit(5);
}

function readJson(path: string, fallback: Record<string, unknown>): Record<string, any> {
  return existsSync(path) && readFileSync(path, "utf8").trim() ? JSON.parse(readFileSync(path, "utf8")) : fallback;
}

function writeJson(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(value, null, 2));
}

// The nearest project configuration at or above a directory, within the test home.
function projectServers(start: string): Record<string, unknown> {
  const top = realpathSync(home);
  for (let directory = existsSync(start) ? realpathSync(start) : "/"; directory.startsWith(top); directory = dirname(directory)) {
    const path = join(directory, ".codex", "config.toml");
    if (!existsSync(path)) continue;
    const { mcp_servers } = Bun.TOML.parse(readFileSync(path, "utf8")) as { mcp_servers: Record<string, { command: string; args: string[] }> };
    return Object.fromEntries(Object.entries(mcp_servers).map(([name, entry]) => [name, { type: "stdio", ...entry, env: null, env_vars: [], cwd: null }]));
  }
  return {};
}

if (binary === "codex") {
  const path = join(process.env.CODEX_HOME ?? join(home, ".codex"), "servers.json");
  const servers = readJson(path, {});
  if (args[1] === "list") {
    const project = { ...projectServers(process.env.PWD ?? ""), ...projectServers(process.cwd()) };
    process.stdout.write(JSON.stringify(Object.entries({ ...servers, ...project }).map(([name, { enabled = true, ...transport }]) => ({ name, enabled, transport }))));
  } else if (args[1] === "add") {
    const [command, ...rest] = args.slice(args.indexOf("--") + 1);
    servers[args[2]!] = { type: "stdio", command, args: rest, env: null, env_vars: [], cwd: null };
    writeJson(path, servers);
  } else if (args[1] === "remove") {
    delete servers[args[2]!];
    writeJson(path, servers);
  }
} else if (binary === "code") {
  const path = readFileSync(join(bin, "vscode-config"), "utf8");
  const config = readJson(path, { servers: {}, inputs: [] });
  const { name, ...entry } = JSON.parse(args[1]!);
  config.servers = { ...config.servers, [name]: entry };
  writeJson(path, config);
} else if (binary === "agy") {
  const path = join(home, ".gemini", "config", "mcp_config.json");
  const config = readJson(path, {});
  config.mcpServers ??= {};
  if (args[1] === "add") {
    const [command, ...rest] = args.slice(args.indexOf("--") + 1);
    config.mcpServers[args[2]!] = { args: rest, command, disabled: false };
  } else if (args[1] === "remove") {
    if (!config.mcpServers[args[2]!]) {
      process.stderr.write(`Error: MCP server "${args[2]}" not found\n`);
      process.exit(1);
    }
    delete config.mcpServers[args[2]!];
  }
  writeJson(path, config);
}
