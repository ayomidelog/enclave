import { createRequire } from "node:module";
import type { EnclaveFixtureOptions, EnclaveHarness } from "./index.js";
import { startEnclave } from "./index.js";
import type {
  Fixture,
  FixtureOptions,
  RunnerHooks,
} from "./fixture.js";
import { createFixture } from "./fixture.js";

export type EnclaveVitestOptions = FixtureOptions;
export type EnclaveVitestFixture = Fixture;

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
  starter: (
    opts: EnclaveFixtureOptions,
  ) => Promise<EnclaveHarness> = startEnclave,
): EnclaveVitestFixture {
  return createFixture("vitest", options, starter, loadRunnerHooks);
}
