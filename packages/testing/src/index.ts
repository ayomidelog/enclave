import { Enclave, SpawnedEnclave } from "@enclave/sdk";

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
  const spawned = await SpawnedEnclave.spawn({
    ...(options.binary !== undefined ? { binary: options.binary } : {}),
    ...(options.sudo !== undefined ? { sudo: options.sudo } : {}),
    prefix: options.prefix ?? "enclave-fixture-",
    timeoutMs: 30_000,
    ...(options.env !== undefined ? { env: options.env } : {}),
  });
  return {
    client: spawned.enclave,
    socketPath: spawned.socketPath,
    stateDir: spawned.stateDir,
    root: spawned.root,
    dispose: () => spawned.dispose(),
  };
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
