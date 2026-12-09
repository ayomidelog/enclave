import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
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

export async function skipIfUnsupported(
  client: Pick<Enclave, "info">,
  capability: string,
): Promise<void> {
  const info = await client.info();
  const capabilities = (info["capabilities"] ?? {}) as unknown as Record<
    string,
    unknown
  >;
  if (!capabilities[capability]) {
    const error = new Error(`enclave daemon does not support capability "${capability}"`);
    (error as NodeJS.ErrnoException).code = "ENCLAVE_TEST_SKIP";
    throw error;
  }
}

export async function captureFailureArtifacts(
  client: Enclave,
  sandbox: string,
  workspace: string,
  dir: string,
): Promise<string[]> {
  const ws = client.sandbox(sandbox).workspace(workspace);
  const jobs: Array<[string, () => Promise<unknown>]> = [
    ["info.json", () => client.info()],
    ["logs.json", () => ws.logs()],
    ["stats.json", () => ws.stats()],
    ["processes.json", () => ws.processes()],
  ];
  await mkdir(dir, { recursive: true });
  const written: string[] = [];
  for (const [file, collect] of jobs) {
    try {
      const data = await collect();
      const path = join(dir, file);
      await writeFile(path, JSON.stringify(data, null, 2));
      written.push(path);
    } catch (error) {
      const detail = error instanceof Error ? (error.stack ?? error.message) : String(error);
      await writeFile(join(dir, `${file}.error`), `${detail}\n`);
    }
  }
  return written;
}

export { Enclave, EnclaveError } from "@enclave/sdk";
export type {
  EnclaveError as EnclaveErrorType,
  Event,
  ExecResult,
  SandboxInfo,
  WorkspaceInfo,
} from "@enclave/sdk";
