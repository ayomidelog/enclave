import { createHash, createPublicKey, verify } from "node:crypto";
import fs from "node:fs/promises";

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export class SignatureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignatureError";
  }
}

export interface MinisignKey {
  keyId: Buffer;
  publicKey: Buffer;
}

export async function readPublicKey(path: string): Promise<MinisignKey> {
  const text = await fs.readFile(path, "utf8");
  return parsePublicKey(text);
}

export function parsePublicKey(text: string): MinisignKey {
  const lines = text.split("\n").filter((line) => line !== "");
  if (lines.length < 2) throw new SignatureError("public key file is truncated");
  const raw = Buffer.from(lines[1] ?? "", "base64");
  if (raw.length !== 42 || (raw.subarray(0, 2).toString("hex") !== "4564" && raw.subarray(0, 2).toString("hex") !== "4544")) {
    throw new SignatureError("not a minisign public key");
  }
  return { keyId: raw.subarray(2, 10), publicKey: raw.subarray(10, 42) };
}

export async function verifyFile(
  file: string,
  signatureFile: string,
  key: MinisignKey,
): Promise<void> {
  const [data, text] = await Promise.all([
    fs.readFile(file),
    fs.readFile(signatureFile, "utf8"),
  ]);
  const lines = text.split("\n");
  if (lines.length < 4 || !lines[2]?.startsWith("trusted comment: ")) {
    throw new SignatureError(`${signatureFile} is not a minisig file`);
  }
  const first = Buffer.from(lines[1] ?? "", "base64");
  if (first.length !== 74) throw new SignatureError("minisig body is truncated");
  const prehashed = first.subarray(0, 2).toString("hex");
  if (prehashed !== "4544") {
    throw new SignatureError("only prehashed minisign signatures are accepted");
  }
  if (!first.subarray(2, 10).equals(key.keyId)) {
    throw new SignatureError("signature key id does not match the pinned key");
  }
  const signature = first.subarray(10, 74);
  const trustedText = (lines[2] ?? "").slice("trusted comment: ".length);
  const global = Buffer.from(lines[3] ?? "", "base64");
  if (global.length !== 64) throw new SignatureError("minisig global signature is truncated");
  const spki = createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, key.publicKey]),
    format: "der",
    type: "spki",
  });
  const digest = createHash("blake2b512").update(data).digest();
  if (!verify(null, digest, spki, signature)) {
    throw new SignatureError(`${file} does not match its signature`);
  }
  const globalMessage = Buffer.concat([signature, Buffer.from(trustedText)]);
  if (!verify(null, globalMessage, spki, global)) {
    throw new SignatureError(`${signatureFile} has an invalid global signature`);
  }
}
