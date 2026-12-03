#!/usr/bin/env -S bun --no-env-file
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { untarGz, unzip } from "../src/service/update";
import { compareVersions } from "../src/service/version";
import { configuredPublicKeys, publicKeyOf, signChecksums, signingKey } from "./sign-release";
import { tarGz, zip, type ArchiveEntry } from "./archive";
import { packageRoots, thirdPartyNotices } from "./notices";

const PACKAGE = resolve(import.meta.dir, "..");
const ENTRY = join(PACKAGE, "src/index.ts");
const DIST = join(PACKAGE, "dist");
const BUNDLE = join(DIST, "secstant.js");
const RELEASE = join(DIST, "release");
const MANIFEST = join(PACKAGE, "packaging/manifest.json");
const LAUNCHER = join(PACKAGE, "packaging/launch");
const INSTALLERS = ["install.sh", "install.ps1"];
// The Bun release that runs this build and is placed inside every executable. The workflows install the same version.
const BUN_VERSION = "1.4.4";
// Bun does not verify a runtime it downloads, so the build downloads each one itself and checks it first.
// SHA-256 of each archive, from SHASUMS256.txt of the bun-v1.4.4 release. Replace all five when BUN_VERSION changes.
const RUNTIMES: Record<string, { archive: string; sha256: string }> = {
  "bun-linux-x64": { archive: "bun-linux-x64.zip", sha256: "bf8ccbfb2b0b80159e0f9a6d15c55317add8077534dbc6130a3edb52fccb395c" },
  "bun-linux-arm64": { archive: "bun-linux-aarch64.zip", sha256: "baa6bb36f51d6e58561e02bbea825038a9df454f673d6d776e8bbf86f8c7850e" },
  "bun-darwin-x64": { archive: "bun-darwin-x64.zip", sha256: "50a3491f73abc2fe81673171a85762d3bc2cc1680ccecadd983de99adf77977e" },
  "bun-darwin-arm64": { archive: "bun-darwin-aarch64.zip", sha256: "c240d7f0ccb90c263a849fcdb09b7ee62630d921348ed6aafda86b9d577bc510" },
  "bun-windows-x64": { archive: "bun-windows-x64.zip", sha256: "cd2c0fccc78f3ede1f50ca827a15f063eda13d4d150a3d0674f4f6e323d864a5" },
};
const TARGETS = Object.keys(RUNTIMES);
const RUNTIME_CACHE = join(PACKAGE, "node_modules/.cache/bun-runtimes", BUN_VERSION);
const DOWNLOAD_TIMEOUT_MS = 300_000;
const HOST = `bun-${process.platform === "win32" ? "windows" : process.platform}-${process.arch}`;
const SEMVER = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
const USAGE = `usage: bun --no-env-file scripts/build.ts [--version <version>] [--target <name>]...
targets: ${TARGETS.join(", ")} (default: all)`;

class BuildError extends Error {}

interface Options {
  version: string;
  targets: string[];
}

function packageVersion(): string {
  const version: unknown = JSON.parse(readFileSync(join(PACKAGE, "package.json"), "utf-8")).version;
  if (typeof version !== "string" || !SEMVER.test(version)) {
    throw new BuildError(`the version in ${join(PACKAGE, "package.json")} is not a semantic version; fix it or pass --version <version>`);
  }
  return version;
}

export function releaseMinimum(minimum: unknown, version: string): string {
  if (typeof minimum !== "string" || !SEMVER.test(minimum)) {
    throw new BuildError(`minimumVersion in ${join(PACKAGE, "package.json")} is not a semantic version`);
  }
  if (!SEMVER.test(version) || compareVersions(minimum, version) > 0) {
    throw new BuildError(`minimumVersion ${minimum} requires a release version of at least ${minimum}, got ${version}`);
  }
  return minimum;
}

function parse(argv: string[]): Options {
  let version: string | null = null;
  const chosen = new Set<string>();
  for (let index = 0; index < argv.length; index += 1) {
    const name = argv[index];
    const value = argv[index + 1];
    if (name !== "--version" && name !== "--target") throw new BuildError(`unknown argument ${name}\n${USAGE}`);
    if (value === undefined || value.startsWith("--")) throw new BuildError(`${name} needs a value\n${USAGE}`);
    index += 1;
    if (name === "--version") {
      version = value;
      continue;
    }
    const target = value.startsWith("bun-") ? value : `bun-${value}`;
    if (!TARGETS.includes(target)) throw new BuildError(`unknown target ${value}\n${USAGE}`);
    chosen.add(target);
  }
  const targets = TARGETS.filter((target) => chosen.size === 0 || chosen.has(target));
  return {
    version: version ?? packageVersion(),
    targets: [...targets.filter((target) => target === HOST), ...targets.filter((target) => target !== HOST)],
  };
}

async function bundle(version: string, publicKeys: readonly string[]): Promise<{ code: string; inputs: string[] }> {
  try {
    const result = await Bun.build({
      entrypoints: [ENTRY],
      target: "bun",
      metafile: true,
      define: {
        SECSTANT_CLI_VERSION: JSON.stringify(version),
        ...(publicKeys.length > 0 ? { SECSTANT_RELEASE_PUBLIC_KEYS: JSON.stringify(publicKeys.join(",")) } : {}),
      },
    });
    if (!result.success || result.outputs.length !== 1 || !result.metafile) {
      throw new BuildError(result.logs.map((log) => String(log)).join("\n") || `expected one output and its inputs, got ${result.outputs.length}`);
    }
    return { code: await result.outputs[0].text(), inputs: Object.keys(result.metafile.inputs) };
  } catch (error) {
    const detail = error instanceof AggregateError ? error.errors.map((item) => String(item)).join("\n") : String(error);
    throw new BuildError(`bundling ${ENTRY} failed:\n${detail}`);
  }
}

async function download(url: string): Promise<Uint8Array> {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
  } catch (error) {
    throw new BuildError(`downloading ${url} failed: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export async function verifiedArchive(archive: string, sha256: string, cache: string, fetchArchive = download): Promise<Buffer> {
  const cached = join(cache, archive);
  const matches = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex") === sha256;
  if (statSync(cached, { throwIfNoEntry: false })?.isFile()) {
    const bytes = readFileSync(cached);
    if (matches(bytes)) return bytes;
  }
  const url = `https://github.com/oven-sh/bun/releases/download/bun-v${BUN_VERSION}/${archive}`;
  const bytes = Buffer.from(await fetchArchive(url));
  if (!matches(bytes)) {
    throw new BuildError(`${url} does not match its pinned SHA-256\nexpected ${sha256}\nreceived ${createHash("sha256").update(bytes).digest("hex")}`);
  }
  mkdirSync(cache, { recursive: true });
  writeFileSync(cached, bytes);
  return bytes;
}

async function runtime(target: string): Promise<string> {
  const { archive, sha256 } = RUNTIMES[target];
  const name = `${archive.replace(/\.zip$/, "")}/${target.includes("windows") ? "bun.exe" : "bun"}`;
  const bytes = Buffer.from(unzip(await verifiedArchive(archive, sha256, RUNTIME_CACHE), name));
  // The pinned runtimes are the standard builds. On a system that runs another build of Bun, such as musl or baseline, the executable would not start.
  if (target === HOST && !bytes.equals(readFileSync(process.execPath))) {
    throw new BuildError(`${process.execPath} is not the standard Bun ${BUN_VERSION} build for ${HOST.replace(/^bun-/, "")}, so an executable for this system cannot be built here; musl (Alpine) and baseline builds of Bun are not supported`);
  }
  const path = join(DIST, "runtime", name);
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, bytes, { mode: 0o755 });
  return path;
}

function binaryName(target: string): string {
  const name = target.replace(/^bun-/, "secstant-");
  return target.includes("windows") ? `${name}.exe` : name;
}

export function compileCommand(target: string, runtime: string, outfile: string): string[] {
  return [
    process.execPath,
    "build",
    "--compile",
    "--define=SECSTANT_NATIVE_BUILD=true",
    `--target=${target}`,
    `--compile-executable-path=${runtime}`,
    "--no-compile-autoload-dotenv",
    "--no-compile-autoload-bunfig",
    `--outfile=${outfile}`,
    BUNDLE,
  ];
}

function compile(target: string, runtime: string): string {
  const outfile = join(DIST, binaryName(target));
  const result = Bun.spawnSync(
    compileCommand(target, runtime, outfile),
    // Only the verified runtime may be used. Without --compile-executable-path, Bun's own download now fails instead of fetching an unchecked runtime.
    { cwd: PACKAGE, stdout: "pipe", stderr: "pipe", env: { ...process.env, BUN_COMPILE_TARGET_TARBALL_URL: "https://bun-runtime-download.invalid" } },
  );
  if (!result.success || !statSync(outfile, { throwIfNoEntry: false })?.isFile()) {
    rmSync(outfile, { force: true });
    const output = `${result.stdout.toString()}${result.stderr.toString()}`.trim();
    throw new BuildError(`bun build --compile --target=${target} failed (exit code ${result.exitCode}):\n${output || "no output"}`);
  }
  return outfile;
}

function pack(target: string, binary: string, notices: ArchiveEntry[]): string {
  const platform = target.replace(/^bun-/, "");
  const windows = platform.startsWith("windows");
  const executable = { name: windows ? "secstant.exe" : "secstant", data: readFileSync(binary), mode: 0o755 };
  const archive = join(RELEASE, `secstant-${platform}.${windows ? "zip" : "tar.gz"}`);
  writeFileSync(archive, windows ? zip([executable, ...notices]) : tarGz([executable, ...notices]));
  return archive;
}

function packMcpBundle(binaries: string[], version: string, notices: ArchiveEntry[]): string {
  const manifest = JSON.stringify({ ...JSON.parse(readFileSync(MANIFEST, "utf-8")), version }, null, 2);
  const outfile = join(RELEASE, "secstant.mcpb");
  writeFileSync(
    outfile,
    zip([
      { name: "manifest.json", data: Buffer.from(manifest), mode: 0o644 },
      ...notices,
      { name: "server/launch", data: readFileSync(LAUNCHER), mode: 0o755 },
      ...binaries.map((binary) => ({ name: `server/${basename(binary)}`, data: readFileSync(binary), mode: 0o755 })),
    ]),
  );
  return outfile;
}

export function requireNotices(archive: string, notices: ArchiveEntry[]): void {
  const bytes = readFileSync(archive);
  for (const notice of notices) {
    let found: Uint8Array | null = null;
    try {
      found = archive.endsWith(".tar.gz") ? untarGz(bytes, notice.name) : unzip(bytes, notice.name);
    } catch {}
    if (!found || !Buffer.from(found).equals(notice.data)) throw new BuildError(`${basename(archive)} does not hold the expected ${notice.name}`);
  }
}

function size(path: string): string {
  const bytes = statSync(path).size;
  return bytes < 1024 * 1024 ? `${Math.ceil(bytes / 1024)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

async function run(argv: string[]): Promise<number> {
  const options = parse(argv);
  if (Bun.version !== BUN_VERSION) {
    throw new BuildError(`this build needs Bun ${BUN_VERSION}, the version of the pinned runtimes, and this is Bun ${Bun.version}`);
  }
  const minimum = releaseMinimum(JSON.parse(readFileSync(join(PACKAGE, "package.json"), "utf-8")).minimumVersion, options.version);
  const key = signingKey();
  const configured = configuredPublicKeys();
  const publicKeys = key ? [...new Set([publicKeyOf(key), ...configured])] : configured;
  rmSync(DIST, { recursive: true, force: true });
  mkdirSync(RELEASE, { recursive: true });
  const { code, inputs } = await bundle(options.version, publicKeys);
  writeFileSync(BUNDLE, code, { mode: 0o755 });
  // The licenses of the bundled software require their text to go with every copy of the executable.
  const noticeFiles: ArchiveEntry[] = [
    { name: "LICENSE", data: readFileSync(join(PACKAGE, "LICENSE")), mode: 0o644 },
    { name: "THIRD_PARTY_NOTICES.txt", data: Buffer.from(thirdPartyNotices(packageRoots(inputs), Bun.version)), mode: 0o644 },
  ];
  const released: string[] = [];
  const binaries: string[] = [];
  console.log(`secstant ${options.version}`);
  console.log(`bundled ${basename(BUNDLE)} (${size(BUNDLE)})`);
  const failures: string[] = [];
  for (const target of options.targets) {
    try {
      const outfile = compile(target, await runtime(target));
      console.log(`compiled ${basename(outfile)} (${size(outfile)})`);
      binaries.push(outfile);
      const archive = pack(target, outfile, noticeFiles);
      released.push(archive);
      console.log(`packed ${basename(archive)} (${size(archive)})`);
    } catch (error) {
      if (!(error instanceof BuildError)) throw error;
      failures.push(target);
      console.error(`error: ${error.message}`);
    }
  }
  rmSync(join(DIST, "runtime"), { recursive: true, force: true });
  if (binaries.length === TARGETS.length) {
    const bundle = packMcpBundle(binaries, options.version, noticeFiles);
    released.push(bundle);
    console.log(`packed ${basename(bundle)} (${size(bundle)})`);
  } else {
    console.log(`skipped secstant.mcpb: it holds every system, and ${binaries.length} of ${TARGETS.length} were built`);
  }
  // Each archive is read back, so a writer that leaves the notices out stops the build.
  for (const archive of released) requireNotices(archive, noticeFiles);
  for (const name of INSTALLERS) {
    copyFileSync(join(PACKAGE, "scripts", name), join(RELEASE, name));
    released.push(join(RELEASE, name));
  }
  writeFileSync(join(RELEASE, "VERSION"), `${options.version}\n`);
  released.push(join(RELEASE, "VERSION"));
  writeFileSync(join(RELEASE, "MIN_VERSION"), `${minimum}\n`);
  released.push(join(RELEASE, "MIN_VERSION"));
  const sums = released.map((path) => `${createHash("sha256").update(readFileSync(path)).digest("hex")}  ${basename(path)}\n`).join("");
  writeFileSync(join(RELEASE, "SHA256SUMS"), sums);
  console.log(`wrote SHA256SUMS (${released.length} files) in ${RELEASE}`);
  if (key) {
    signChecksums(RELEASE, key);
    console.log(`signed SHA256SUMS in ${RELEASE}`);
  }
  if (failures.length > 0) {
    console.error(`error: ${failures.length} target(s) failed: ${failures.join(", ")}`);
    return 1;
  }
  return 0;
}

if (import.meta.main) {
  try {
    process.exit(await run(process.argv.slice(2)));
  } catch (error) {
    if (!(error instanceof BuildError)) throw error;
    console.error(`error: ${error.message}`);
    process.exit(1);
  }
}
