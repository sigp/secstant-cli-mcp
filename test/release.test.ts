import { expect, test } from "bun:test";
import { createHash, generateKeyPairSync, verify } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tarGz, zip } from "../scripts/archive";
import { compileCommand, releaseMinimum, requireNotices, verifiedArchive } from "../scripts/build";
import { packageRoots, thirdPartyNotices } from "../scripts/notices";
import { unzip } from "../src/service/update";

test("the newest executable can satisfy the published minimum, including prereleases", () => {
  expect(releaseMinimum("0.2.0", "0.2.0")).toBe("0.2.0");
  expect(releaseMinimum("0.2.0-rc.2", "0.2.0-rc.10")).toBe("0.2.0-rc.2");
  expect(releaseMinimum("0.2.0-rc.10", "0.2.0")).toBe("0.2.0-rc.10");
  expect(() => releaseMinimum("0.3.0", "0.2.0")).toThrow("0.3.0");
  expect(() => releaseMinimum("0.2.0", "0.2.0-rc.10")).toThrow("0.2.0");
});

test("release signing requires the private key for an embedded public key", () => {
  const dir = mkdtempSync(join(tmpdir(), "secstant-sign-"));
  const pair = generateKeyPairSync("ed25519");
  const other = generateKeyPairSync("ed25519");
  const encoded = pair.publicKey.export({ format: "der", type: "spki" }).toString("base64");
  const sign = (key: string) => Bun.spawnSync([process.execPath, "--no-env-file", join(import.meta.dir, "../scripts/sign-release.ts"), dir], {
    env: { ...process.env, SECSTANT_TRUSTED_KEYS: encoded, SECSTANT_SIGNING_KEY: key },
  });
  const listing = Buffer.from("fixture checksums\n");
  const signature = join(dir, "SHA256SUMS.sig");
  try {
    writeFileSync(join(dir, "SHA256SUMS"), listing);
    expect(sign("").success).toBe(false);
    expect(sign(other.privateKey.export({ type: "pkcs8", format: "pem" }).toString()).success).toBe(false);
    expect(existsSync(signature)).toBe(false);
    expect(sign(pair.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64")).success).toBe(true);
    expect(verify(null, listing, pair.publicKey, Buffer.from(readFileSync(signature, "utf8").trim(), "base64"))).toBe(true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a Bun runtime is used only when its archive matches the pinned checksum", async () => {
  const cache = mkdtempSync(join(tmpdir(), "secstant-runtime-"));
  try {
    const genuine = zip([{ name: "bun-linux-x64/bun", data: Buffer.from("genuine runtime"), mode: 0o755 }]);
    const tampered = zip([{ name: "bun-linux-x64/bun", data: Buffer.from("tampered runtime"), mode: 0o755 }]);
    const pinned = createHash("sha256").update(genuine).digest("hex");
    const urls: string[] = [];
    const serve = (bytes: Uint8Array) => async (url: string) => {
      urls.push(url);
      return bytes;
    };

    await expect(verifiedArchive("bun-linux-x64.zip", pinned, cache, serve(tampered))).rejects.toThrow("SHA-256");
    expect(existsSync(join(cache, "bun-linux-x64.zip"))).toBe(false);

    expect(Buffer.from(unzip(await verifiedArchive("bun-linux-x64.zip", pinned, cache, serve(genuine)), "bun-linux-x64/bun")).toString()).toBe("genuine runtime");
    expect(new Set(urls).size).toBe(1);
    expect(urls[0]).toMatch(/^https:\/\/github\.com\/oven-sh\/bun\/releases\/download\/bun-v[0-9.]+\/bun-linux-x64\.zip$/);

    // A verified copy is reused without a download. A changed copy is not trusted.
    const offline = async (): Promise<Uint8Array> => {
      throw new Error("no download expected");
    };
    expect((await verifiedArchive("bun-linux-x64.zip", pinned, cache, offline)).equals(genuine)).toBe(true);
    writeFileSync(join(cache, "bun-linux-x64.zip"), tampered);
    await expect(verifiedArchive("bun-linux-x64.zip", pinned, cache, offline)).rejects.toThrow("no download expected");
    await expect(verifiedArchive("bun-linux-x64.zip", pinned, cache, serve(tampered))).rejects.toThrow("SHA-256");
    expect((await verifiedArchive("bun-linux-x64.zip", pinned, cache, serve(genuine))).equals(genuine)).toBe(true);
  } finally {
    rmSync(cache, { recursive: true, force: true });
  }
});

test("the compiler is given the verified runtime for every target", () => {
  // Without this argument Bun uses its own executable, a cached runtime or an unchecked download.
  for (const target of ["bun-linux-x64", "bun-darwin-arm64", "bun-windows-x64"]) {
    const command = compileCommand(target, "/verified/bun", "/out/secstant");
    expect(command).toContain(`--target=${target}`);
    expect(command).toContain("--compile-executable-path=/verified/bun");
  }
});

test("the notices carry the license text of every package the bundler read", () => {
  const dir = mkdtempSync(join(tmpdir(), "secstant-notices-"));
  const addPackage = (path: string, name: string, license: string | null) => {
    mkdirSync(join(dir, path), { recursive: true });
    writeFileSync(join(dir, path, "package.json"), JSON.stringify({ name, version: "1.2.3", license: "MIT" }));
    if (license !== null) writeFileSync(join(dir, path, "LICENSE"), license);
    return join(dir, path, "dist/index.js");
  };
  try {
    const inputs = [
      join(dir, "src/index.ts"),
      addPackage("node_modules/zebra", "zebra", "Copyright (c) Zebra authors\n\nPermission is hereby granted\n"),
      join(dir, "node_modules/zebra/dist/other.js"),
      addPackage("node_modules/@scope/alpha", "@scope/alpha", "Copyright (c) Alpha authors"),
      addPackage("node_modules/zebra/node_modules/nested", "nested", "Copyright (c) Nested authors"),
    ];
    const roots = packageRoots(inputs);
    expect(roots).toEqual([join(dir, "node_modules/@scope/alpha"), join(dir, "node_modules/zebra"), join(dir, "node_modules/zebra/node_modules/nested")]);
    expect(packageRoots(["C:\\repo\\node_modules\\@scope\\alpha\\dist\\index.js"])[0]).toEndWith("node_modules\\@scope\\alpha");

    const notices = thirdPartyNotices(roots, "9.8.7");
    expect(notices).toContain("Bun 9.8.7");
    expect(notices).toContain("https://github.com/oven-sh/bun/blob/bun-v9.8.7/LICENSE.md");
    for (const expected of ["@scope/alpha 1.2.3 (MIT)", "Copyright (c) Alpha authors", "zebra 1.2.3 (MIT)", "Permission is hereby granted", "nested 1.2.3 (MIT)", "Copyright (c) Nested authors"]) {
      expect(notices).toContain(expected);
    }
    expect(notices.indexOf("@scope/alpha 1.2.3")).toBeLessThan(notices.indexOf("nested 1.2.3"));
    expect(notices.indexOf("nested 1.2.3")).toBeLessThan(notices.indexOf("zebra 1.2.3"));

    // A notice file is added to the license text. Alone, or beside an empty license file, it is not a license.
    writeFileSync(join(dir, "node_modules/zebra/NOTICE"), "This distribution contains Zebra.");
    const withNotice = thirdPartyNotices([join(dir, "node_modules/zebra")], "9.8.7");
    expect(withNotice.indexOf("Permission is hereby granted")).toBeGreaterThan(0);
    expect(withNotice.indexOf("This distribution contains Zebra.")).toBeGreaterThan(withNotice.indexOf("Permission is hereby granted"));
    for (const license of [null, " \n"]) {
      addPackage("node_modules/unlicensed", "unlicensed", license);
      writeFileSync(join(dir, "node_modules/unlicensed/NOTICE"), "This distribution contains Unlicensed.");
      expect(() => thirdPartyNotices([join(dir, "node_modules/unlicensed")], "9.8.7")).toThrow("unlicensed 1.2.3 is in the executable");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an archive without the expected license files stops the build", () => {
  const dir = mkdtempSync(join(tmpdir(), "secstant-archive-"));
  const executable = { name: "secstant", data: Buffer.from("executable"), mode: 0o755 };
  const notices = [
    { name: "LICENSE", data: Buffer.from("license text"), mode: 0o644 },
    { name: "THIRD_PARTY_NOTICES.txt", data: Buffer.from("notice text"), mode: 0o644 },
  ];
  const write = (name: string, entries: typeof notices) => {
    writeFileSync(join(dir, name), name.endsWith(".tar.gz") ? tarGz(entries) : zip(entries));
    return join(dir, name);
  };
  try {
    for (const name of ["secstant-linux-x64.tar.gz", "secstant-windows-x64.zip", "secstant.mcpb"]) {
      expect(() => requireNotices(write(name, [executable, ...notices]), notices)).not.toThrow();
      expect(() => requireNotices(write(name, [executable, notices[0]]), notices)).toThrow(`${name} does not hold the expected THIRD_PARTY_NOTICES.txt`);
      expect(() => requireNotices(write(name, [executable, { ...notices[0], data: Buffer.from("another license") }, notices[1]]), notices)).toThrow(`${name} does not hold the expected LICENSE`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
