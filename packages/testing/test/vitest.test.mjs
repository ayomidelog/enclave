import assert from "node:assert/strict";
import test from "node:test";

import { enclaveFixture } from "../dist/vitest.js";

function stubStarter() {
  const calls = { starts: 0, disposes: 0, ensures: [], deletes: [] };
  const client = {
    sandbox(name) {
      return {
        ensure: async () => {
          calls.ensures.push(["sandbox", name]);
          return { changed: true };
        },
        workspace(wsName) {
          return {
            name: wsName,
            ensure: async () => {
              calls.ensures.push(["workspace", wsName]);
              return { changed: true };
            },
            delete: async () => {
              calls.deletes.push(wsName);
              return { changed: true };
            },
          };
        },
      };
    },
  };
  const starter = async () => {
    calls.starts += 1;
    return {
      client,
      socketPath: "/tmp/fake.sock",
      stateDir: "/tmp/fake",
      root: "/tmp/fake",
      dispose: async () => {
        calls.disposes += 1;
      },
    };
  };
  return { calls, starter };
}

test("loads without vitest installed and exposes fixture hooks", () => {
  const fixture = enclaveFixture();
  assert.equal(typeof fixture.setup, "function");
  assert.equal(typeof fixture.teardown, "function");
  assert.equal(typeof fixture.workspace, "function");
  assert.equal(fixture.harness(), undefined);
});

test("setup starts one shared harness and workspace() scopes per-test workspaces", async () => {
  const { calls, starter } = stubStarter();
  const fixture = enclaveFixture({ sandbox: "shared" }, starter);

  const first = await fixture.setup();
  assert.equal(first, await fixture.setup());
  assert.equal(calls.starts, 1);
  assert.deepEqual(calls.ensures[0], ["sandbox", "shared"]);

  const a = await fixture.workspace();
  const b = await fixture.workspace();
  assert.notEqual(a.name, b.name);
  assert.deepEqual(calls.ensures.slice(1), [
    ["workspace", a.name],
    ["workspace", b.name],
  ]);

  await fixture.teardown();
  assert.equal(calls.disposes, 1);
  assert.equal(fixture.harness(), undefined);
  await fixture.teardown();
  assert.equal(calls.disposes, 1);
});

test("keepOnFailure preserves the harness root on teardown", async () => {
  const { calls, starter } = stubStarter();
  const fixture = enclaveFixture({ keepOnFailure: true }, starter);
  await fixture.setup();
  await fixture.teardown();
  assert.equal(calls.disposes, 0);
});
