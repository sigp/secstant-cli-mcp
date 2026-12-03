import { expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { windowsCleanupScript } from "../src/service/mcp-install";

test.skipIf(process.platform !== "win32")("cleanup exits when Windows keeps denying deletion", () => {
  const dir = mkdtempSync(join(tmpdir(), "secstant-cleanup-"));
  const retired = join(dir, "secstant.exe.test.old");
  writeFileSync(retired, "retired copy");
  try {
    chmodSync(retired, 0o444);
    const command = Buffer.from(`& { ${windowsCleanupScript} } -TimeoutMs 1500`, "utf16le").toString("base64");
    const started = performance.now();
    const worker = Bun.spawnSync(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", command], {
      env: { ...process.env, SECSTANT_RETIRED_EXECUTABLE: retired },
      timeout: 20000,
    });
    expect(worker.exitCode).toBe(2);
    expect(performance.now() - started).toBeGreaterThanOrEqual(1500);
    expect(readFileSync(retired, "utf8")).toBe("retired copy");
  } finally {
    if (existsSync(retired)) chmodSync(retired, 0o644);
    rmSync(dir, { recursive: true, force: true });
  }
}, 25000);
