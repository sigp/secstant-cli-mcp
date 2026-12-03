import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const [installed, replacement] = process.argv.slice(2).map((path) => resolve(path));
assert(installed && replacement, "expected the installed CI executable and its replacement");
const home = mkdtempSync(join(tmpdir(), "secstant-live-uninstall-"));
const env = {
  ...process.env, HOME: home, USERPROFILE: home, XDG_CONFIG_HOME: home,
  CLAUDE_CONFIG_DIR: home, SECSTANT_CREDENTIALS_STORE: "file",
};
const client = new Client({ name: "uninstall-smoke", version: "1" });
try {
  await client.connect(new StdioClientTransport({ command: installed, args: ["mcp"], env }));
  const result = Bun.spawnSync([installed, "uninstall"], { env });
  assert.equal(result.exitCode, 0, result.stderr.toString() + result.stdout.toString());
  assert(!existsSync(installed), "uninstall left the original path occupied");
  copyFileSync(replacement, installed);

  // Keep the original process alive beyond the Windows helper's initial deletion attempt.
  await Bun.sleep(5000);
  await client.ping();
} finally {
  try {
    await client.close();
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}
