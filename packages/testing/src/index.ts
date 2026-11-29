import { execFile, spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { Enclave } from "@enclave/sdk";

const run = promisify(execFile);

export interface EnclaveFixtureOptions {
  binary?: string;
  sudo?: boolean;
  prefix?: string;
  keepOnFailure?: boolean;
  env?: NodeJS.ProcessEnv;
}

export interface EnclaveHarness {
  client: Enclave;
  socketPath: string;
  stateDir: string;
  root: string;
  dispose(): Promise<void>;
}

export async function startEnclave(
  options: EnclaveFixtureOptions = {},
): Promise<EnclaveHarness> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-fixture-"));
  const stateDir = path.join(root, "state");
  const socketPath = path.join(root, "manager.sock");
  const pidFile = path.join(root, "manager.pid");
  const binary = options.binary ?? process.env["ENCLAVE_BIN"] ?? "enclave";
  const environment = { ...process.env, ...options.env };
  const command = options.sudo === false ? binary : "sudo";
  const prefixArgs = options.sudo === false ? [] : ["-E", binary];
  await run(
    command,
    [
      ...prefixArgs,
      "--socket",
      socketPath,
      "daemon",
      "start",
      "--state-dir",
      stateDir,
      "--pid-file",
      pidFile,
      "--ephemeral",
      "--wait-secs",
      "30",
    ],
    { env: environment },
  );

  const client = await Enclave.connect({ socketPath });
  const dispose = async () => {
    try {
      await run(
        command,
        [...prefixArgs, "--socket", socketPath, "daemon", "stop"],
        { env: environment },
      );
    } catch {
      // A missing daemon is already disposed.
    }
    if (!options.keepOnFailure) {
      await fs.rm(root, { recursive: true, force: true });
    }
  };

  return { client, socketPath, stateDir, root, dispose };
}

export async function withEnclave<T>(
  action: (harness: EnclaveHarness) => Promise<T>,
  options: EnclaveFixtureOptions = {},
): Promise<T> {
  const harness = await startEnclave(options);
  let failed = false;
  try {
    return await action(harness);
  } catch (error) {
    failed = true;
    if (options.keepOnFailure) {
      process.stderr.write(
        `enclave fixture kept at ${harness.root}; socket ${harness.socketPath}\n`,
      );
    }
    throw error;
  } finally {
    if (!failed || !options.keepOnFailure) {
      await harness.dispose();
    }
  }
}

export { Enclave, EnclaveError } from "@enclave/sdk";
export type {
  EnclaveError as EnclaveErrorType,
  Event,
  ExecResult,
  SandboxInfo,
  WorkspaceInfo,
} from "@enclave/sdk";
