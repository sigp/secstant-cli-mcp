import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { tarGz, zip } from "../scripts/archive";

const INSTALLER = resolve(import.meta.dir, "../scripts/install.sh");
const TARGET = `${process.platform}-${process.arch}`;
const ASSET = `secstant-${TARGET}.tar.gz`;
const unix = process.platform === "linux" || process.platform === "darwin";

let root: string;
let server: ReturnType<typeof Bun.serve>;

function fakeSecstant(version: string): Buffer {
  return tarGz([{ name: "secstant", data: Buffer.from(`#!/bin/sh\necho "secstant ${version}"\n`), mode: 0o755 }]);
}

function publish(version: string, options: { latest?: boolean; checksum?: string; asset?: string; binaryVersion?: string } = {}): void {
  const archive = fakeSecstant(options.binaryVersion ?? version);
  const directory = join(root, "download", `v${version}`);
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, ASSET), archive);
  const checksum = options.checksum ?? createHash("sha256").update(archive).digest("hex");
  writeFileSync(join(directory, "SHA256SUMS"), `${checksum}  ${options.asset ?? ASSET}\n`);
  if (options.latest) {
    mkdirSync(join(root, "latest", "download"), { recursive: true });
    writeFileSync(join(root, "latest", "download", "VERSION"), `${version}\n`);
  }
}

async function install(binDir: string, args: string[] = [], env: Record<string, string> = {}) {
  const child = Bun.spawn(["sh", INSTALLER, ...args], {
    env: { PATH: process.env.PATH ?? "", HOME: binDir, SECSTANT_DOWNLOAD_URL: `http://127.0.0.1:${server.port}`, SECSTANT_BIN_DIR: binDir, ...env },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  return { stdout, stderr, exitCode };
}

function installedVersion(binDir: string): string {
  return Bun.spawnSync([join(binDir, "secstant"), "--version"]).stdout.toString().trim();
}

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "secstant-install-"));
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const file = Bun.file(join(root, decodeURIComponent(new URL(request.url).pathname)));
      return (await file.exists()) ? new Response(file) : new Response("not found\n", { status: 404 });
    },
  });
  publish("1.2.3");
  publish("1.3.0", { latest: true });
  publish("8.8.8", { binaryVersion: "1.2.3" });
  publish("6.6.6", { checksum: "0".repeat(64) });
  publish("7.7.7", { asset: "secstant-plan9-mips.tar.gz" });
});

afterAll(() => {
  server.stop(true);
  rmSync(root, { recursive: true, force: true });
});

describe.skipIf(!unix)("install.sh", () => {
  test("installs the latest release and prints the commands to run next", async () => {
    const binDir = mkdtempSync(join(root, "bin-"));
    const result = await install(binDir);
    expect(result.stderr).toContain("is not on PATH");
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain(`Installed secstant 1.3.0 at ${binDir}/secstant`);
    expect(result.stdout).toContain(`${binDir}/secstant login`);
    expect(result.stdout).toContain(`${binDir}/secstant mcp install`);
    expect(installedVersion(binDir)).toBe("secstant 1.3.0");
    expect(readdirSync(binDir)).toEqual(["secstant"]);
  });

  test("the printed command works from an install directory with shell characters", async () => {
    const binDir = mkdtempSync(join(root, "Ada's $tools-"));
    const result = await install(binDir, ["1.3.0"]);
    expect(result.exitCode).toBe(0);
    const login = result.stdout.split("\n").find((line) => line.endsWith("to sign in"))!;
    const command = login.slice(0, login.indexOf(" login"));
    const probe = Bun.spawnSync(["sh", "-c", `${command} --version`]);
    expect(probe.exitCode).toBe(0);
    expect(probe.stdout.toString().trim()).toBe("secstant 1.3.0");
  });

  test("installs the version given as an argument or in SECSTANT_VERSION, with or without a leading v", async () => {
    const byArgument = mkdtempSync(join(root, "bin-"));
    expect((await install(byArgument, ["v1.2.3"])).exitCode).toBe(0);
    expect(installedVersion(byArgument)).toBe("secstant 1.2.3");

    const byEnvironment = mkdtempSync(join(root, "bin-"));
    expect((await install(byEnvironment, [], { SECSTANT_VERSION: "1.2.3" })).exitCode).toBe(0);
    expect(installedVersion(byEnvironment)).toBe("secstant 1.2.3");
  });

  test("a mislabeled release keeps the installed binary and neighboring files", async () => {
    const binDir = mkdtempSync(join(root, "bin-"));
    writeFileSync(join(binDir, "secstant.partial"), "unrelated");
    expect((await install(binDir, ["1.3.0"])).exitCode).toBe(0);
    const result = await install(binDir, ["8.8.8"]);
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain("does not report secstant 8.8.8");
    expect(installedVersion(binDir)).toBe("secstant 1.3.0");
    expect(readFileSync(join(binDir, "secstant.partial"), "utf8")).toBe("unrelated");
    expect(readdirSync(binDir).sort()).toEqual(["secstant", "secstant.partial"]);
  });

  test("refuses a directory at the install path without writing inside it", async () => {
    const binDir = mkdtempSync(join(root, "bin-"));
    const target = join(binDir, "secstant");
    mkdirSync(target);
    expect((await install(binDir, ["1.3.0"])).exitCode).toBe(1);
    expect(readdirSync(target)).toEqual([]);
  });

  test("verifies the archive when the install directory contains a literal backslash", async () => {
    const binDir = mkdtempSync(join(root, "literal\\tools-"));
    const result = await install(binDir, ["1.3.0"]);
    expect(result.exitCode).toBe(0);
    expect(installedVersion(binDir)).toBe("secstant 1.3.0");
    expect(result.stdout).toContain(`Installed secstant 1.3.0 at ${binDir}/secstant`);
    expect(result.stdout).toContain(`'${binDir}/secstant' login`);
  });

  test("a wrong checksum fails and keeps the installed version", async () => {
    const binDir = mkdtempSync(join(root, "bin-"));
    expect((await install(binDir, ["1.2.3"])).exitCode).toBe(0);
    const result = await install(binDir, ["6.6.6"]);
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain(`the checksum of ${ASSET} is`);
    expect(installedVersion(binDir)).toBe("secstant 1.2.3");
    expect(readdirSync(binDir)).toEqual(["secstant"]);
  });

  test("a release without a build for this platform, and a version that does not exist, fail without installing", async () => {
    const binDir = mkdtempSync(join(root, "bin-"));
    const unbuilt = await install(binDir, ["7.7.7"]);
    expect(unbuilt.exitCode).toBe(1);
    expect(unbuilt.stderr).toContain(`secstant 7.7.7 has no build for ${TARGET}`);
    const missing = await install(binDir, ["9.9.9"]);
    expect(missing.exitCode).toBe(1);
    expect(missing.stderr).toContain("download/v9.9.9/SHA256SUMS failed");
    expect(existsSync(join(binDir, "secstant"))).toBe(false);
  });
});

describe("zip", () => {
  test.skipIf(Bun.which("unzip") === null)("unzip restores the files and the executable bit", () => {
    const directory = mkdtempSync(join(root, "zip-"));
    const archive = join(directory, "bundle.zip");
    writeFileSync(
      archive,
      zip([
        { name: "manifest.json", data: Buffer.from('{"name":"secstant"}'), mode: 0o644 },
        { name: "server/secstant", data: Buffer.from("#!/bin/sh\necho ok\n"), mode: 0o755 },
      ]),
    );
    expect(Bun.spawnSync(["unzip", "-q", archive, "-d", directory]).exitCode).toBe(0);
    expect(readFileSync(join(directory, "manifest.json"), "utf-8")).toBe('{"name":"secstant"}');
    expect(Bun.spawnSync([join(directory, "server/secstant")]).stdout.toString()).toBe("ok\n");
  });
});
