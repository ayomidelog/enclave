import { createRequire } from "node:module";
import type { EnclaveFixtureOptions, EnclaveHarness } from "./index.js";
import { startEnclave } from "./index.js";
import type {
  Fixture,
  FixtureOptions,
  RunnerHooks,
} from "./fixture.js";
import { createFixture } from "./fixture.js";

export type EnclaveNodeOptions = FixtureOptions;
export type EnclaveNodeFixture = Fixture;

interface NodeHooks {
  before(fn: () => Promise<unknown>): void;
  after(fn: () => Promise<unknown>): void;
  afterEach(fn: () => Promise<unknown>): void;
}

function loadRunnerHooks(): RunnerHooks | undefined {
  try {
    const require = createRequire(import.meta.url);
    const runner = require("node:test") as Partial<NodeHooks>;
    if (
      typeof runner.before !== "function" ||
      typeof runner.after !== "function" ||
      typeof runner.afterEach !== "function"
    ) {
      return undefined;
    }
    return {
      beforeAll: (fn) => runner.before?.(fn),
      afterAll: (fn) => runner.after?.(fn),
      afterEach: (fn) => runner.afterEach?.(fn),
    };
  } catch {
    return undefined;
  }
}

export function enclaveFixture(
  options: EnclaveNodeOptions = {},
  starter: (
    opts: EnclaveFixtureOptions,
  ) => Promise<EnclaveHarness> = startEnclave,
): EnclaveNodeFixture {
  return createFixture("node", options, starter, loadRunnerHooks);
}
