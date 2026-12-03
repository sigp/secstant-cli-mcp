import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tarGz, zip } from "../scripts/archive";
import { ToolError } from "../src/kernel/errors";
import { releaseTarget, requireMinimumVersion, untarGz, unzip, update } from "../src/service/update";

const unix = process.platform === "linux" || process.platform === "darwin";
const TARGET = unix ? releaseTarget() : "linux-x64";
const ASSET = `secstant-${TARGET}.tar.gz`;

let root: string;
let server: ReturnType<typeof Bun.serve>;

function script(version: string, exitCode = 0): Buffer {
  return Buffer.from(`#!/bin/sh\necho "secstant ${version}"\nexit ${exitCode}\n`);
}

function publish(version: string, options: { latest?: boolean; checksum?: string; asset?: string; exitCode?: number; binaryVersion?: string } = {}): void {
  const archive = tarGz([{ name: "secstant", data: script(options.binaryVersion ?? version, options.exitCode), mode: 0o755 }]);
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

function installed(version: string): { executable: string; directory: string; version: () => string } {
  const directory = mkdtempSync(join(root, "bin-"));
  const executable = join(directory, "secstant");
  writeFileSync(executable, script(version), { mode: 0o755 });
  return { executable, directory, version: () => Bun.spawnSync([executable, "--version"]).stdout.toString().trim() };
}

async function failure(work: Promise<unknown>): Promise<ToolError> {
  try {
    await work;
  } catch (error) {
    if (error instanceof ToolError) return error;
    throw error;
  }
  throw new Error("the update did not fail");
}

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "secstant-update-"));
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const file = Bun.file(join(root, decodeURIComponent(new URL(request.url).pathname)));
      return (await file.exists()) ? new Response(file) : new Response("not found\n", { status: 404 });
    },
  });
  process.env.SECSTANT_DOWNLOAD_URL = `http://127.0.0.1:${server.port}`;
  publish("1.2.3");
  publish("1.3.0", { latest: true });
  publish("5.5.5", { exitCode: 1 });
  publish("6.6.6", { checksum: "0".repeat(64) });
  publish("8.8.8", { binaryVersion: "1.2.3" });
  publish("7.7.7", { asset: "secstant-plan9-mips.tar.gz" });
});

afterAll(() => {
  delete process.env.SECSTANT_DOWNLOAD_URL;
  server.stop(true);
  rmSync(root, { recursive: true, force: true });
});

test("minimum-version refresh backs off briefly on failure and keeps the last known floor", async () => {
  const previousHome = process.env.XDG_CONFIG_HOME;
  const previousMirror = process.env.SECSTANT_DOWNLOAD_URL;
  process.env.XDG_CONFIG_HOME = join(root, "version-config");
  let now = Date.now();
  const clock = spyOn(Date, "now").mockImplementation(() => now);
  let minimum: string | null = null;
  let requests = 0;
  const read = async () => {
    requests++;
    return minimum === null ? new Response(null, { status: 503 }) : new Response(minimum);
  };
  const check = () => requireMinimumVersion("1.0.0", Object.assign(read, { preconnect: fetch.preconnect }));
  try {
    await check();
    minimum = "2.0.0";
    now += 59_999;
    await check();
    expect(requests).toBe(1);
    now++;
    await expect(check()).rejects.toMatchObject({ code: "client_outdated", message: expect.stringContaining("secstant.mcpb") });
    now += 86_399_999;
    await expect(check()).rejects.toMatchObject({ code: "client_outdated" });
    expect(requests).toBe(2);
    now++;
    minimum = "invalid version";
    await expect(check()).rejects.toMatchObject({ code: "client_outdated" });
    minimum = "1.0.0";
    now += 59_999;
    await expect(check()).rejects.toMatchObject({ code: "client_outdated" });
    expect(requests).toBe(3);
    now++;
    await check();
    expect(requests).toBe(4);
    process.env.SECSTANT_DOWNLOAD_URL = "https://another-mirror.example";
    await check();
    expect(requests).toBe(5);
  } finally {
    clock.mockRestore();
    if (previousHome === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = previousHome;
    if (previousMirror === undefined) delete process.env.SECSTANT_DOWNLOAD_URL;
    else process.env.SECSTANT_DOWNLOAD_URL = previousMirror;
  }
});

describe.skipIf(!unix)("secstant update", () => {
  test("replaces the executable with the latest release", async () => {
    const current = installed("1.2.3");
    const downloads: string[] = [];
    const result = await update({ executable: current.executable, current: "1.2.3", target: TARGET, onDownload: (version) => downloads.push(version) });
    expect(result).toEqual({ from: "1.2.3", to: "1.3.0", updated: true, executable: current.executable });
    expect(downloads).toEqual(["1.3.0"]);
    expect(current.version()).toBe("secstant 1.3.0");
    expect(readdirSync(current.directory)).toEqual(["secstant"]);
  });

  test("updating preserves unrelated backups in the install directory", async () => {
    const current = installed("1.2.3");
    const backup = join(current.directory, "secstant.manual-backup.old");
    writeFileSync(backup, "previous installation");
    await update({ executable: current.executable, current: "1.2.3", target: TARGET });
    expect(await Bun.file(backup).text()).toBe("previous installation");
  });

  test("downloads nothing when the latest release is installed or older", async () => {
    const latest = installed("1.3.0");
    expect((await update({ executable: latest.executable, current: "1.3.0", target: TARGET })).updated).toBe(false);
    const newer = installed("2.0.0-rc.1");
    const result = await update({ executable: newer.executable, current: "2.0.0-rc.1", target: TARGET });
    expect(result).toMatchObject({ from: "2.0.0-rc.1", to: "1.3.0", updated: false });
    expect(newer.version()).toBe("secstant 2.0.0-rc.1");
  });

  test("automatic update follows release and prerelease precedence", async () => {
    for (const [from, to, expected] of [
      ["0.9.9", "0.10.0", true],
      ["1.0.0-rc.2", "1.0.0", true],
      ["1.0.0-rc.10", "1.0.0-rc.2", false],
      ["1.0.0-2", "1.0.0-1a", true],
      ["1.0.0-9007199254740993", "1.0.0-9007199254740992", false],
    ] as const) {
      publish(to);
      const fetchRelease = ((url: string) => url.endsWith("/latest/download/VERSION") ? new Response(to) : fetch(url)) as typeof fetch;
      const current = installed(from);
      const result = await update({ executable: current.executable, current: from, target: TARGET, fetchFn: fetchRelease });
      expect(result.updated).toBe(expected);
      expect(current.version()).toBe(`secstant ${expected ? to : from}`);
    }
  });

  test("installs the version that is named, also an older one", async () => {
    const current = installed("1.3.0");
    const result = await update({ executable: current.executable, current: "1.3.0", version: "v1.2.3", target: TARGET });
    expect(result).toMatchObject({ from: "1.3.0", to: "1.2.3", updated: true });
    expect(current.version()).toBe("secstant 1.2.3");
  });

  test("a valid checksum for the wrong version keeps the old executable", async () => {
    const current = installed("1.3.0");
    const result = await failure(update({ executable: current.executable, current: "1.3.0", version: "8.8.8", target: TARGET }));
    expect(result.code).toBe("version_mismatch");
    expect(current.version()).toBe("secstant 1.3.0");
    expect(readdirSync(current.directory)).toEqual(["secstant"]);
  });

  test("a wrong checksum, a build that does not start and a missing build keep the installed version", async () => {
    const current = installed("1.2.3");
    const options = { executable: current.executable, current: "1.2.3", target: TARGET };
    expect((await failure(update({ ...options, version: "6.6.6" }))).code).toBe("checksum_mismatch");
    expect((await failure(update({ ...options, version: "5.5.5" }))).message).toBe("the downloaded secstant does not start on this system");
    expect((await failure(update({ ...options, version: "7.7.7" }))).message).toBe(`secstant 7.7.7 has no build for ${TARGET}`);
    expect((await failure(update({ ...options, version: "9.9.9" }))).message).toBe("secstant has no release 9.9.9");
    expect(current.version()).toBe("secstant 1.2.3");
    expect(readdirSync(current.directory)).toEqual(["secstant"]);
  });
});

describe("release versions and archives", () => {
  test("the archives that the build writes are read back", () => {
    const data = Buffer.from("x".repeat(70_000));
    const entries = [
      { name: "README", data: Buffer.from("readme"), mode: 0o644 },
      { name: "secstant.exe", data, mode: 0o755 },
    ];
    expect(Buffer.from(unzip(zip(entries), "secstant.exe")).equals(data)).toBe(true);
    expect(Buffer.from(untarGz(tarGz(entries), "secstant.exe")).equals(data)).toBe(true);
    expect(() => unzip(zip(entries), "missing")).toThrow("the archive has no missing");
  });

  test("names the build of each supported system", () => {
    expect(releaseTarget("darwin", "arm64")).toBe("darwin-arm64");
    expect(releaseTarget("win32", "x64")).toBe("windows-x64");
    expect(() => releaseTarget("freebsd", "x64")).toThrow("no secstant build for freebsd on x64");
  });
});
