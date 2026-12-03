import { createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export function signingKey(): KeyObject | null {
  const supplied = process.env.SECSTANT_SIGNING_KEY?.trim();
  if (!supplied) return null;
  let key: KeyObject;
  try {
    key = supplied.includes("-----BEGIN")
      ? createPrivateKey(supplied)
      : createPrivateKey({ key: Buffer.from(supplied, "base64"), format: "der", type: "pkcs8" });
  } catch {
    throw new Error("SECSTANT_SIGNING_KEY is not a PEM or base64 PKCS8 private key");
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Error("SECSTANT_SIGNING_KEY is not an Ed25519 key");
  return key;
}

export function configuredPublicKeys(): string[] {
  const supplied = (process.env.SECSTANT_TRUSTED_KEYS ?? "").split(",").map((value) => value.trim()).filter(Boolean);
  for (const value of supplied) {
    let trusted: KeyObject;
    try {
      trusted = createPublicKey({ key: Buffer.from(value, "base64"), format: "der", type: "spki" });
    } catch {
      throw new Error("SECSTANT_TRUSTED_KEYS holds a value that is not a base64 SPKI public key");
    }
    if (trusted.asymmetricKeyType !== "ed25519") throw new Error("SECSTANT_TRUSTED_KEYS holds a key that is not Ed25519");
  }
  return supplied;
}

export function publicKeyOf(key: KeyObject): string {
  return createPublicKey(key).export({ type: "spki", format: "der" }).toString("base64");
}

export function signChecksums(directory: string, key: KeyObject): void {
  const sums = readFileSync(join(directory, "SHA256SUMS"));
  writeFileSync(join(directory, "SHA256SUMS.sig"), sign(null, sums, key).toString("base64") + "\n");
}

if (import.meta.main) {
  const key = signingKey();
  if (!key || !configuredPublicKeys().includes(publicKeyOf(key))) {
    throw new Error("the release signing key must match a public key embedded by the tag build");
  }
  signChecksums(process.argv[2], key);
}
