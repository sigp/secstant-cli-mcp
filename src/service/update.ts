import { compareVersions } from "./version";
import { createHash, createPublicKey, randomUUID, verify } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { gunzipSync, inflateRawSync } from "node:zlib";
import { ToolError, UsageError } from "../kernel/errors";
import { configDir } from "./credentials";
import { deleteWhenReleased } from "./mcp-install";

export { compareVersions } from "./version";

declare const SECSTANT_RELEASE_PUBLIC_KEYS: string | undefined;

const RELEASES = "https://github.com/sigp/secstant-cli-mcp/releases";
const RELEASE_PUBLIC_KEYS: string[] = typeof SECSTANT_RELEASE_PUBLIC_KEYS === "string" ? SECSTANT_RELEASE_PUBLIC_KEYS.split(",").filter(Boolean) : [];
const VERSION = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
const DOWNLOAD_TIMEOUT_MS = 10 * 60_000;
const MINIMUM_VERSION_TIMEOUT_MS = 3_000;
const MINIMUM_VERSION_RETRY_MS = 60_000;
const MINIMUM_VERSION_INTERVAL_MS = 24 * 60 * 60_000;
const TAR_BLOCK = 512;

export interface UpdateOptions {
  executable: string;
  current: string;
  version?: string;
  target?: string;
  fetchFn?: typeof fetch;
  onDownload?: (version: string) => void;
}

export interface UpdateResult {
  from: string;
  to: string;
  updated: boolean;
  executable: string;
}

function releaseBase(): string {
  const base = (process.env.SECSTANT_DOWNLOAD_URL?.trim() || RELEASES).replace(/\/+$/, "");
  if (!/^(https:\/\/|http:\/\/(127\.0\.0\.1|localhost)([:/]|$))/.test(base)) {
    throw new ToolError("invalid_download_address", `${base} is not an https address`);
  }
  return base;
}

export function releaseTarget(platform: NodeJS.Platform = process.platform, arch: string = process.arch): string {
  const os = platform === "win32" ? "windows" : platform;
  if (!["darwin", "linux", "windows"].includes(os) || !["x64", "arm64"].includes(arch) || (os === "windows" && arch !== "x64")) {
    throw new ToolError("no_build", `no secstant build for ${os} on ${arch}`);
  }
  return `${os}-${arch}`;
}

interface MinimumVersionCache {
  checkedAt: number | null;
  failedAt?: number;
  source: string;
  minimum: string | null;
}

function minimumVersionPath(): string {
  return join(configDir(), "min-version.json");
}

function cachedMinimumVersion(source: string): MinimumVersionCache | null {
  try {
    const cached = JSON.parse(readFileSync(minimumVersionPath(), "utf-8")) as Partial<MinimumVersionCache> | null;
    if (!cached || cached.source !== source) return null;
    const minimum = typeof cached.minimum === "string" && VERSION.test(cached.minimum) ? cached.minimum : null;
    const checkedAt = minimum !== null && typeof cached.checkedAt === "number" ? cached.checkedAt : null;
    const failedAt = typeof cached.failedAt === "number" ? cached.failedAt : undefined;
    return { checkedAt, failedAt, source, minimum: checkedAt === null ? null : minimum };
  } catch {
    return null;
  }
}

function storeMinimumVersion(cache: MinimumVersionCache): void {
  try {
    mkdirSync(configDir(), { recursive: true, mode: 0o700 });
    const partial = `${minimumVersionPath()}.${process.pid}.tmp`;
    writeFileSync(partial, `${JSON.stringify(cache, null, 2)}\n`, { mode: 0o600 });
    renameSync(partial, minimumVersionPath());
  } catch {
    return;
  }
}

async function publishedMinimumVersion(source: string, fetchFn: typeof fetch): Promise<string | null> {
  const response = await fetchFn(`${source}/latest/download/MIN_VERSION`, { redirect: "follow", signal: AbortSignal.timeout(MINIMUM_VERSION_TIMEOUT_MS) });
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    return null;
  }
  const minimum = (await response.text()).trim();
  return VERSION.test(minimum) ? minimum : null;
}

async function minimumVersion(fetchFn: typeof fetch): Promise<string | null> {
  try {
    const source = releaseBase();
    const cached = cachedMinimumVersion(source);
    const lastAttempt = cached?.failedAt ?? cached?.checkedAt;
    if (cached && lastAttempt != null) {
      const age = Date.now() - lastAttempt;
      const interval = cached.failedAt !== undefined ? MINIMUM_VERSION_RETRY_MS : MINIMUM_VERSION_INTERVAL_MS;
      if (age >= 0 && age < interval) return cached.minimum;
    }
    const minimum = await publishedMinimumVersion(source, fetchFn).catch(() => null);
    if (minimum !== null) {
      storeMinimumVersion({ source, minimum, checkedAt: Date.now() });
      return minimum;
    }
    const previous = cached?.minimum ?? null;
    storeMinimumVersion({ source, minimum: previous, checkedAt: cached?.checkedAt ?? null, failedAt: Date.now() });
    return previous;
  } catch {
    return null;
  }
}

export async function requireMinimumVersion(current: string, fetchFn: typeof fetch = fetch): Promise<void> {
  if (!VERSION.test(current)) return;
  const minimum = await minimumVersion(fetchFn);
  if (minimum !== null && compareVersions(current, minimum) < 0) {
    throw new ToolError("client_outdated", `secstant ${current} is older than the minimum version ${minimum}. Run secstant update and restart any CLI-backed MCP server. For Claude Desktop, install the latest secstant.mcpb and restart Desktop.`);
  }
}

function field(block: Uint8Array, start: number, length: number): string {
  const bytes = block.subarray(start, start + length);
  const end = bytes.indexOf(0);
  return Buffer.from(end < 0 ? bytes : bytes.subarray(0, end)).toString("utf-8").trim();
}

export function untarGz(archive: Uint8Array, name: string): Uint8Array {
  const tar = gunzipSync(archive);
  for (let offset = 0; offset + TAR_BLOCK <= tar.length; ) {
    const entry = field(tar, offset, 100);
    if (!entry) break;
    const size = Number.parseInt(field(tar, offset + 124, 12), 8);
    if (entry === name) return tar.subarray(offset + TAR_BLOCK, offset + TAR_BLOCK + size);
    offset += TAR_BLOCK + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;
  }
  throw new ToolError("update_failed", `the archive has no ${name}`);
}

export function unzip(archive: Uint8Array, name: string): Uint8Array {
  const zip = Buffer.from(archive.buffer, archive.byteOffset, archive.byteLength);
  const end = zip.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (end >= 0) {
    let offset = zip.readUInt32LE(end + 16);
    for (let index = 0; index < zip.readUInt16LE(end + 10) && zip.readUInt32LE(offset) === 0x02014b50; index += 1) {
      const nameLength = zip.readUInt16LE(offset + 28);
      if (zip.toString("utf-8", offset + 46, offset + 46 + nameLength) === name) {
        const local = zip.readUInt32LE(offset + 42);
        const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
        const data = zip.subarray(start, start + zip.readUInt32LE(offset + 20));
        return zip.readUInt16LE(offset + 10) === 0 ? data : inflateRawSync(data);
      }
      offset += 46 + nameLength + zip.readUInt16LE(offset + 30) + zip.readUInt16LE(offset + 32);
    }
  }
  throw new ToolError("update_failed", `the archive has no ${name}`);
}

async function download(fetchFn: typeof fetch, url: string): Promise<Uint8Array> {
  let response: Response;
  try {
    response = await fetchFn(url, { redirect: "follow", signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
  } catch (error) {
    throw new ToolError("download_failed", `downloading ${url} failed: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!response.ok) throw new ToolError("download_failed", `downloading ${url} failed: HTTP ${response.status}`, response.status);
  return new Uint8Array(await response.arrayBuffer());
}

function signedByRelease(listing: Uint8Array, signature: Uint8Array, publicKeys: readonly string[]): boolean {
  const decoded = Buffer.from(Buffer.from(signature).toString("utf-8").trim(), "base64");
  return publicKeys.some((publicKey) => {
    try {
      const key = createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" });
      return verify(null, listing, key, decoded);
    } catch {
      return false;
    }
  });
}

function replace(executable: string, data: Uint8Array, version: string): void {
  const windows = process.platform === "win32";
  const directory = dirname(executable);
  const name = basename(executable);
  const operation = randomUUID();
  const partial = join(directory, `.${name}.${operation}.partial${windows ? ".exe" : ""}`);
  try {
    writeFileSync(partial, data, { mode: 0o755, flag: "wx" });
    const probe = Bun.spawnSync([partial, "--version"], { stdin: "ignore", stdout: "pipe", stderr: "ignore" });
    if (!probe.success) {
      throw new ToolError("update_failed", "the downloaded secstant does not start on this system");
    }
    if (probe.stdout.toString().trim() !== `secstant ${version}`) {
      throw new ToolError("version_mismatch", `the downloaded executable does not report secstant ${version}`);
    }
    if (!windows) {
      renameSync(partial, executable);
      return;
    }
    const old = `${executable}.${operation}.old`;
    renameSync(executable, old);
    try {
      renameSync(partial, executable);
    } catch (error) {
      renameSync(old, executable);
      throw error;
    }
    if (!deleteWhenReleased(old)) {
      process.stderr.write(`Updated secstant. Windows cleanup could not start. Remove ${old} after closing the old client.\n`);
    }
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError("update_failed", `${executable} could not be replaced: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    rmSync(partial, { force: true });
  }
}

export async function update(options: UpdateOptions): Promise<UpdateResult> {
  const fetchFn = options.fetchFn ?? fetch;
  const base = releaseBase();
  const target = options.target ?? releaseTarget();
  const requested = options.version?.trim().replace(/^v/, "");
  const version = requested ?? Buffer.from(await download(fetchFn, `${base}/latest/download/VERSION`)).toString("utf-8").trim();
  if (!VERSION.test(version)) throw new UsageError(`${version || "an empty value"} is not a secstant version`);

  const result = { from: options.current, to: version, executable: options.executable };
  if (version === options.current) return { ...result, updated: false };
  if (!requested && VERSION.test(options.current) && compareVersions(options.current, version) > 0) return { ...result, updated: false };

  const asset = `secstant-${target}.${target.startsWith("windows") ? "zip" : "tar.gz"}`;
  const release = `${base}/download/v${version}`;
  const listing = await download(fetchFn, `${release}/SHA256SUMS`).catch((error) => {
    if (error instanceof ToolError && error.status === 404) throw new ToolError("unknown_version", `secstant has no release ${version}`, 404);
    throw error;
  });
  if (RELEASE_PUBLIC_KEYS.length > 0) {
    const signature = await download(fetchFn, `${release}/SHA256SUMS.sig`).catch((error) => {
      if (error instanceof ToolError && error.status === 404) throw new ToolError("signature_missing", `secstant ${version} has no SHA256SUMS.sig`, 404);
      throw error;
    });
    if (!signedByRelease(listing, signature, RELEASE_PUBLIC_KEYS)) {
      throw new ToolError("signature_invalid", `the signature of SHA256SUMS for secstant ${version} is not valid`);
    }
  }
  const sums = Buffer.from(listing).toString("utf-8");
  const expected = sums
    .split("\n")
    .map((line) => line.trim().split(/\s+/))
    .find((columns) => columns[1] === asset)?.[0];
  if (!expected) throw new ToolError("no_build", `secstant ${version} has no build for ${target}`);

  options.onDownload?.(version);
  const archive = await download(fetchFn, `${release}/${asset}`);
  const actual = createHash("sha256").update(archive).digest("hex");
  if (actual !== expected.toLowerCase()) throw new ToolError("checksum_mismatch", `the checksum of ${asset} is ${actual}, expected ${expected}`);

  replace(options.executable, target.startsWith("windows") ? unzip(archive, "secstant.exe") : untarGz(archive, "secstant"), version);
  return { ...result, updated: true };
}
