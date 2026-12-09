import type { WorkspaceResource, WorkspaceSpec } from "@enclave/sdk";
import type { EnclaveFixtureOptions, EnclaveHarness } from "./index.js";
import { startEnclave } from "./index.js";

export interface RunnerHooks {
  beforeAll(fn: () => Promise<unknown>): void;
  afterAll(fn: () => Promise<unknown>): void;
  afterEach(fn: () => Promise<unknown>): void;
}

export interface FixtureOptions extends EnclaveFixtureOptions {
  sandbox?: string;
  workspacePrefix?: string;
  hooks?: RunnerHooks;
}

export interface Fixture {
  readonly options: FixtureOptions;
  setup(): Promise<EnclaveHarness>;
  teardown(): Promise<void>;
  workspace(name?: string, spec?: WorkspaceSpec): Promise<WorkspaceResource>;
  harness(): EnclaveHarness | undefined;
}

export function createFixture(
  defaultSandbox: string,
  options: FixtureOptions = {},
  starter: (
    opts: EnclaveFixtureOptions,
  ) => Promise<EnclaveHarness> = startEnclave,
  loadHooks?: () => RunnerHooks | undefined,
): Fixture {
  const sandboxName = options.sandbox ?? defaultSandbox;
  const prefix = options.workspacePrefix ?? "test";
  let harness: EnclaveHarness | undefined;
  let serial = 0;
  let perTest: WorkspaceResource[] = [];

  async function setup(): Promise<EnclaveHarness> {
    if (harness) return harness;
    harness = await starter(options);
    await harness.client.sandbox(sandboxName).ensure({});
    return harness;
  }

  async function cleanupWorkspaces(): Promise<void> {
    const pending = perTest;
    perTest = [];
    for (const ws of pending) {
      try {
        await ws.delete();
      } catch {
        continue;
      }
    }
  }

  async function teardown(): Promise<void> {
    const active = harness;
    harness = undefined;
    perTest = [];
    if (!active) return;
    if (options.keepOnFailure) {
      process.stderr.write(
        `enclave fixture kept at ${active.root}; socket ${active.socketPath}\n`,
      );
      return;
    }
    await active.dispose();
  }

  async function workspace(
    name = `${prefix}-${serial++}`,
    spec: WorkspaceSpec = {},
  ): Promise<WorkspaceResource> {
    const active = await setup();
    const ws = active.client.sandbox(sandboxName).workspace(name);
    await ws.ensure(spec);
    perTest.push(ws);
    return ws;
  }

  try {
    const hooks = options.hooks ?? loadHooks?.();
    hooks?.beforeAll(() => setup());
    hooks?.afterEach(() => cleanupWorkspaces());
    hooks?.afterAll(() => teardown());
  } catch {
    // A present-but-unusable runner must not break plain usage.
  }

  return { options, setup, teardown, workspace, harness: () => harness };
}
