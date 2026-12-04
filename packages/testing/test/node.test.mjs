import assert from "node:assert/strict";
import test from "node:test";

import { enclaveFixture } from "../dist/node.js";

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

function hookRecorder() {
  const registered = {};
  const hooks = {
    beforeAll: (fn) => {
      registered.beforeAll = fn;
    },
    afterAll: (fn) => {
      registered.afterAll = fn;
    },
    afterEach: (fn) => {
      registered.afterEach = fn;
    },
  };
  return { hooks, registered };
}

test("exposes fixture hooks with injected runners", () => {
  const { hooks } = hookRecorder();
  const { starter } = stubStarter();
  const fixture = enclaveFixture({ hooks }, starter);
  assert.equal(typeof fixture.setup, "function");
  assert.equal(typeof fixture.teardown, "function");
  assert.equal(typeof fixture.workspace, "function");
  assert.equal(fixture.harness(), undefined);
});

test("wires runner hooks to setup, per-test cleanup, and teardown", async () => {
  const { calls, starter } = stubStarter();
  const { hooks, registered } = hookRecorder();
  const fixture = enclaveFixture({ sandbox: "node-wired", hooks }, starter);

  assert.equal(typeof registered.beforeAll, "function");
  assert.equal(typeof registered.afterEach, "function");
  assert.equal(typeof registered.afterAll, "function");

  await registered.beforeAll();
  assert.equal(calls.starts, 1);
  assert.deepEqual(calls.ensures, [["sandbox", "node-wired"]]);

  const ws = await fixture.workspace();
  await registered.afterEach();
  assert.deepEqual(calls.deletes, [ws.name]);

  await registered.afterAll();
  assert.equal(calls.disposes, 1);
});
