import { createRequire } from "node:module";
import type { WorkspaceResource, WorkspaceSpec } from "@enclave/sdk";
import type { EnclaveFixtureOptions, EnclaveHarness } from "./index.js";
import { startEnclave } from "./index.js";

export interface EnclaveVitestOptions extends EnclaveFixtureOptions {
  sandbox?: string;
  workspacePrefix?: string;
}

export interface EnclaveVitestFixture {
  readonly options: EnclaveVitestOptions;
  setup(): Promise<EnclaveHarness>;
  teardown(): Promise<void>;
  workspace(name?: string, spec?: WorkspaceSpec): Promise<WorkspaceResource>;
  harness(): EnclaveHarness | undefined;
}

interface RunnerHooks {
  beforeAll(fn: () => Promise<unknown>): void;
  afterAll(fn: () => Promise<unknown>): void;
  afterEach(fn: () => Promise<unknown>): void;
}

function loadRunnerHooks(): RunnerHooks | undefined {
  try {
    const require = createRequire(import.meta.url);
    const runner = require("vitest") as Partial<RunnerHooks>;
    if (
      typeof runner.beforeAll !== "function" ||
      typeof runner.afterAll !== "function" ||
      typeof runner.afterEach !== "function"
    ) {
      return undefined;
    }
    return runner as RunnerHooks;
  } catch {
    return undefined;
  }
}

export function enclaveFixture(
  options: EnclaveVitestOptions = {},
  starter: (opts: EnclaveFixtureOptions) => Promise<EnclaveHarness> = startEnclave,
): EnclaveVitestFixture {
  const sandboxName = options.sandbox ?? "vitest";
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
    const hooks = loadRunnerHooks();
    hooks?.beforeAll(() => setup());
    hooks?.afterEach(() => cleanupWorkspaces());
    hooks?.afterAll(() => teardown());
  } catch {
    // A present-but-unusable runner must not break plain node:test usage.
  }

  return { options, setup, teardown, workspace, harness: () => harness };
}
