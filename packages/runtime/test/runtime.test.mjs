import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

import {
  archiveName,
  currentVersion,
  doctor,
  install,
  installedVersions,
  parsePublicKey,
  remove,
  resolvePaths,
  use,
  verify,
  verifyFile,
} from "../dist/index.js";

const run = promisify(execFile);
const fixtures = new URL("./fixtures/", import.meta.url).pathname;

test("minisign verifies a tool-signed fixture and rejects tampering", async () => {
  const key = parsePublicKey(
    await fs.readFile(path.join(fixtures, "test.pub"), "utf8"),
  );
  await verifyFile(
    path.join(fixtures, "payload.bin"),
    path.join(fixtures, "payload.bin.minisig"),
    key,
  );
  const other = parsePublicKey(
    await fs.readFile(path.join(fixtures, "other.pub"), "utf8"),
  );
  await assert.rejects(() =>
    verifyFile(
      path.join(fixtures, "payload.bin"),
      path.join(fixtures, "payload.bin.minisig"),
      other,
    ),
  );
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-sig-"));
  try {
    const tampered = path.join(directory, "payload.bin");
    await fs.writeFile(tampered, "tampered payload");
    await assert.rejects(() =>
      verifyFile(tampered, path.join(fixtures, "payload.bin.minisig"), key),
    );
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("archive names follow the host architecture", () => {
  assert.equal(archiveName("x64"), "enclave-linux-x86_64.tar.gz");
  assert.equal(archiveName("arm64"), "enclave-linux-aarch64.tar.gz");
  assert.throws(() => archiveName("ppc64"), /no prebuilt runtime/);
  assert.equal(archiveName(), archiveName(process.arch));
});

async function localArchive() {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-tar-"));
  const binary = path.join(directory, "enclave");
  await fs.writeFile(binary, "#!/bin/sh\necho test-runtime\n");
  const archive = path.join(directory, "enclave-test.tar.gz");
  await run("tar", ["-czf", archive, "-C", directory, "enclave"]);
  return { directory, archive };
}

test("install from a local archive manages versions end to end", async () => {
  const prefix = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-prefix-"));
  const { directory, archive } = await localArchive();
  try {
    const paths = resolvePaths(prefix);
    const manifest = await install({ version: "1.2.3", from: archive, prefix });
    assert.equal(manifest.version, "1.2.3");
    assert.deepEqual(await installedVersions(paths), ["1.2.3"]);
    assert.equal(await currentVersion(paths), "1.2.3");
    assert.equal((await verify(paths)).ok, true);

    await assert.rejects(() => install({ version: "1.2.3", from: archive, prefix }));
    await install({ version: "1.2.3", from: archive, prefix, force: true });

    const manifest2 = await install({ version: "2.0.0", from: archive, prefix });
    assert.equal(manifest2.version, "2.0.0");
    await use(paths, "2.0.0");
    assert.equal(await currentVersion(paths), "2.0.0");
    await assert.rejects(() => remove(paths, "2.0.0"));
    await remove(paths, "1.2.3");
    assert.deepEqual(await installedVersions(paths), ["2.0.0"]);
    await remove(paths, "2.0.0", true);
    assert.equal(await currentVersion(paths), null);
  } finally {
    await fs.rm(prefix, { recursive: true, force: true });
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("install from a local archive rejects a bogus sibling signature", async () => {
  const prefix = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-badsig-"));
  const { directory, archive } = await localArchive();
  try {
    await fs.writeFile(`${archive}.minisig`, "not a signature\n");
    await assert.rejects(() => install({ version: "9.9.9", from: archive, prefix }));
  } finally {
    await fs.rm(prefix, { recursive: true, force: true });
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("doctor reports an install plan for an empty prefix", async () => {
  const prefix = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-doctor-"));
  try {
    const plan = await doctor(prefix);
    assert.equal(plan.binary, null);
    assert.deepEqual(plan.versions, []);
    assert.ok(plan.actions.length > 0);
  } finally {
    await fs.rm(prefix, { recursive: true, force: true });
  }
});

test("the CLI resolves flags before positionals", async () => {
  const prefix = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-cli-"));
  const { directory, archive } = await localArchive();
  try {
    const cli = new URL("../dist/cli.js", import.meta.url).pathname;
    await run(process.execPath, [
      cli, "install", "--version", "3.0.0", "--from", archive, "--prefix", prefix,
    ]);
    const { stdout } = await run(process.execPath, [cli, "path", "--prefix", prefix]);
    assert.equal(stdout.trim(), path.join(prefix, "versions", "3.0.0", "enclave"));
  } finally {
    await fs.rm(prefix, { recursive: true, force: true });
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("verification prefers the operator trust file over the release key", async () => {
  const { verificationKey } = await import("../dist/index.js");
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-runtime-key-"));
  try {
    const paths = resolvePaths(directory);
    const fallback = await verificationKey(paths);
    assert.ok(fallback);
    await fs.mkdir(path.dirname(paths.trustKey), { recursive: true });
    await fs.copyFile(path.join(fixtures, "test.pub"), paths.trustKey);
    const pinned = await verificationKey(paths);
    await verifyFile(
      path.join(fixtures, "payload.bin"),
      path.join(fixtures, "payload.bin.minisig"),
      pinned,
    );
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});
