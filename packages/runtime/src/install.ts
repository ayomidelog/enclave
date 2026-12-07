import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { parsePublicKey, verifyFile } from "./minisign.js";

const run = promisify(execFile);

export const RELEASE_BASE = "https://github.com/ayomidelog/enclave/releases";
export const RELEASE_PUBLIC_KEY = `untrusted comment: minisign public key 86F5C41498C72E9B
RWSbLseYFMT1htDAIURO6RAKBCfHpe5G5SpcrUzK/bB+qIBG2xkHvHKT
`;

export class RuntimeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RuntimeError";
  }
}

export interface Paths {
  prefix: string;
  versions: string;
  current: string;
  trustKey: string;
}

/** The verification key: the operator's trust file first, else the release key. */
export async function verificationKey(paths: Paths) {
  try {
    return parsePublicKey(await fs.readFile(paths.trustKey, "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    return parsePublicKey(RELEASE_PUBLIC_KEY);
  }
}

export function defaultPrefix(): string {
  return (
    process.env["ENCLAVE_RUNTIME_PREFIX"] ??
    (process.env["HOME"] !== undefined
      ? path.join(process.env["HOME"], ".enclave")
      : "/usr/local/lib/enclave")
  );
}

export function resolvePaths(prefix?: string): Paths {
  const root = prefix ?? defaultPrefix();
  return {
    prefix: root,
    versions: path.join(root, "versions"),
    current: path.join(root, "current"),
    trustKey: path.join(root, "trust", "release.pub"),
  };
}

export function archiveName(arch: string = process.arch): string {
  if (arch === "x64") return "enclave-linux-x86_64.tar.gz";
  if (arch === "arm64") return "enclave-linux-aarch64.tar.gz";
  throw new RuntimeError(`no prebuilt runtime for architecture '${arch}'`);
}

export interface Manifest {
  version: string;
  sha256: string;
  source: string;
  installed_at: string;
}

export async function installedVersions(paths: Paths): Promise<string[]> {
  let entries;
  try {
    entries = await fs.readdir(paths.versions, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
}

export async function currentVersion(paths: Paths): Promise<string | null> {
  try {
    const value = (await fs.readFile(paths.current, "utf8")).trim();
    return value === "" ? null : value;
  } catch {
    return null;
  }
}

export async function use(paths: Paths, version: string): Promise<void> {
  const binary = path.join(paths.versions, version, "enclave");
  try {
    await fs.access(binary, fs.constants.X_OK);
  } catch {
    throw new RuntimeError(
      `enclave ${version} is not installed under ${paths.prefix}`,
    );
  }
  await fs.writeFile(paths.current, `${version}\n`, { mode: 0o644 });
}

export async function binaryPath(paths: Paths, version?: string): Promise<string> {
  const selected = version ?? (await currentVersion(paths));
  if (selected === null) {
    throw new RuntimeError(
      `no runtime selected; install one or run \`enclave runtime use\``,
    );
  }
  return path.join(paths.versions, selected, "enclave");
}

export async function remove(
  paths: Paths,
  version: string,
  force = false,
): Promise<void> {
  const directory = path.join(paths.versions, version);
  try {
    const stat = await fs.stat(directory);
    if (!stat.isDirectory()) throw new Error("not a directory");
  } catch {
    throw new RuntimeError(`enclave ${version} is not installed`);
  }
  if ((await currentVersion(paths)) === version && !force) {
    throw new RuntimeError(
      `enclave ${version} is current; pass force or switch versions first`,
    );
  }
  await fs.rm(directory, { recursive: true, force: true });
  if ((await currentVersion(paths)) === version) {
    await fs.rm(paths.current, { force: true });
  }
}

export interface VerifyReport {
  ok: boolean;
  versions: { version: string; ok: boolean; error?: string }[];
}

export async function verify(paths: Paths): Promise<VerifyReport> {
  const versions: VerifyReport["versions"] = [];
  let ok = true;
  for (const version of await installedVersions(paths)) {
    try {
      const manifest: Manifest = JSON.parse(
        await fs.readFile(
          path.join(paths.versions, version, "manifest.json"),
          "utf8",
        ),
      );
      const digest = createHash("sha256")
        .update(await fs.readFile(path.join(paths.versions, version, "enclave")))
        .digest("hex");
      if (digest !== manifest.sha256) {
        throw new Error("binary hash does not match the manifest");
      }
      versions.push({ version, ok: true });
    } catch (error) {
      ok = false;
      versions.push({
        version,
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }
  return { ok, versions };
}

export interface InstallOptions {
  version?: string;
  from?: string;
  channel?: string;
  prefix?: string;
  force?: boolean;
}

export async function latestVersion(channel = "stable"): Promise<string> {
  const url =
    channel === "stable"
      ? "https://api.github.com/repos/ayomidelog/enclave/releases/latest"
      : "https://api.github.com/repos/ayomidelog/enclave/releases?per_page=10";
  const response = await fetch(url, {
    headers: { "user-agent": "enclave-runtime-js/0.1.0", accept: "application/json" },
  });
  if (!response.ok) {
    throw new RuntimeError(`channel lookup failed for ${channel}: HTTP ${response.status}`);
  }
  const value = (await response.json()) as
    | { tag_name?: string }
    | { tag_name?: string }[];
  const tag = Array.isArray(value)
    ? value[0]?.tag_name
    : (value as { tag_name?: string }).tag_name;
  if (tag === undefined || tag === "") {
    throw new RuntimeError(`no release found for channel ${channel}`);
  }
  return tag.replace(/^v/, "");
}

export async function install(options: InstallOptions = {}): Promise<Manifest> {
  const paths = resolvePaths(options.prefix);
  const version = (
    options.version ?? (options.from === undefined ? await latestVersion(options.channel ?? "stable") : "")
  ).replace(/^v/, "");
  if (version === "") throw new RuntimeError("install needs a version");
  const staging = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-"));
  try {
    let archive: string;
    let source: string;
    if (options.from !== undefined) {
      archive = options.from;
      source = options.from;
      const sibling = `${options.from}.minisig`;
      try {
        await fs.access(sibling);
        await verifyFile(archive, sibling, await verificationKey(paths));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    } else {
      const name = archiveName();
      const url = `${RELEASE_BASE}/download/v${version}/${name}`;
      archive = path.join(staging, name);
      await download(`${url}.sha256`, path.join(staging, `${name}.sha256`));
      const expected = (await fs.readFile(path.join(staging, `${name}.sha256`), "utf8"))
        .split(/\s/)[0]
        ?.trim();
      await download(url, archive);
      const digest = createHash("sha256").update(await fs.readFile(archive)).digest("hex");
      if (digest !== expected) {
        throw new RuntimeError(`${name} does not match its published checksum`);
      }
      const signature = path.join(staging, `${name}.minisig`);
      await download(`${url}.minisig`, signature);
      await verifyFile(archive, signature, await verificationKey(paths));
      source = url;
    }
    const destination = path.join(paths.versions, version);
    try {
      const stat = await fs.stat(destination);
      if (stat.isDirectory() && !options.force) {
        throw new RuntimeError(
          `enclave ${version} is already installed; pass force to replace it`,
        );
      }
    } catch (error) {
      if ((error as Error).message.startsWith("enclave ")) throw error;
    }
    const unpacked = path.join(staging, "unpacked");
    await fs.mkdir(unpacked, { recursive: true });
    await run("tar", ["-xzf", archive, "-C", unpacked]);
    const binary = await findBinary(unpacked);
    const binaryHash = createHash("sha256").update(await fs.readFile(binary)).digest("hex");
    const target = path.join(staging, "version");
    await fs.mkdir(target, { recursive: true });
    await fs.copyFile(binary, path.join(target, "enclave"));
    await fs.chmod(path.join(target, "enclave"), 0o755);
    const manifest: Manifest = {
      version,
      sha256: binaryHash,
      source,
      installed_at: new Date().toISOString(),
    };
    await fs.writeFile(path.join(target, "manifest.json"), JSON.stringify(manifest, null, 2));
    await fs.mkdir(paths.versions, { recursive: true });
    await fs.rm(destination, { recursive: true, force: true });
    await fs.rename(target, destination);
    if ((await currentVersion(paths)) === null) {
      await use(paths, version);
    }
    return manifest;
  } finally {
    await fs.rm(staging, { recursive: true, force: true });
  }
}

async function download(url: string, destination: string): Promise<void> {
  const response = await fetch(url, { redirect: "follow" });
  if (!response.ok) {
    throw new RuntimeError(`download failed for ${url}: HTTP ${response.status}`);
  }
  const buffer = Buffer.from(await response.arrayBuffer());
  await fs.writeFile(destination, buffer);
}

async function findBinary(directory: string): Promise<string> {
  const entries = await fs.readdir(directory);
  for (const entry of entries) {
    if (entry === "enclave" || entry.startsWith("enclave-linux-")) {
      return path.join(directory, entry);
    }
  }
  throw new RuntimeError("archive does not contain an enclave binary");
}

export interface DoctorPlan {
  binary: string | null;
  prefix: string;
  versions: string[];
  current: string | null;
  actions: string[];
}

export async function doctor(prefix?: string): Promise<DoctorPlan> {
  const paths = resolvePaths(prefix);
  const versions = await installedVersions(paths);
  const current = await currentVersion(paths);
  const actions: string[] = [];
  if (versions.length === 0) {
    actions.push("install a runtime: enclave-runtime install --version <version>");
  }
  if (current === null && versions.length > 0) {
    actions.push(`select a version: enclave-runtime use ${versions[0] ?? ""}`);
  }
  let binary: string | null = null;
  try {
    binary = await binaryPath(paths);
    await fs.access(binary, fs.constants.X_OK);
  } catch {
    binary = null;
    if (versions.length > 0) actions.push("repair the install: reinstall the current version");
  }
  return { binary, prefix: paths.prefix, versions, current, actions };
}
