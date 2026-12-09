import assert from "node:assert/strict";
import test from "node:test";

import { Enclave, SandboxResource, WorkspaceResource } from "@enclave/sdk";
import { FakeEnclave, FakeSandbox, FakeWorkspace } from "../dist/fake.js";

function methods(cls) {
  return Object.getOwnPropertyNames(cls.prototype).filter(
    (name) => name !== "constructor" && typeof cls.prototype[name] === "function",
  );
}

test("sandbox and workspace CRUD round-trips in memory", async () => {
  const fake = new FakeEnclave();
  const sandbox = fake.sandbox("demo");
  const first = await sandbox.ensure({});
  assert.equal(first.changed, true);
  assert.equal(first.value.name, "demo");
  const second = await sandbox.ensure({});
  assert.equal(second.changed, false);
  assert.deepEqual(await sandbox.get(), first.value);

  const ws = sandbox.workspace("app");
  const created = await ws.ensure({});
  assert.equal(created.changed, true);
  assert.equal(created.value.status, "running");
  assert.equal((await ws.ensure({})).changed, false);
  assert.equal((await ws.get()).name, "app");
  assert.deepEqual(await ws.delete(), { changed: true });
  await assert.rejects(() => ws.get(), /not found/);
  assert.deepEqual(await sandbox.delete(), { changed: true });
  await assert.rejects(() => sandbox.get(), /not found/);
});

test("exec returns a default result, scripted results, and injected errors", async () => {
  const fake = new FakeEnclave();
  const ws = fake.sandbox("demo").workspace("app");
  await assert.rejects(() => ws.ensure({}), /sandbox demo not found/);
  await fake.sandbox("demo").ensure({});
  await ws.ensure({});

  const def = await ws.exec(["uname"]);
  assert.equal(def.exitCode, 0);
  assert.deepEqual(def.stdout, Buffer.alloc(0));
  assert.equal(def.effectiveCwd, "/home");

  fake.scriptExec(["pnpm", "build"], { exitCode: 0, stdout: "built\n" });
  const scripted = await ws.exec(["pnpm", "build"]);
  assert.equal(scripted.exitCode, 0);
  assert.equal(scripted.stdout.toString(), "built\n");

  const failure = new Error("boom");
  fake.failNext("exec", failure);
  await assert.rejects(() => ws.exec(["pnpm", "build"]), /boom/);
  assert.equal((await ws.exec(["pnpm", "build"])).exitCode, 0);
});

test("fake resources expose the same method names as the real resource classes", () => {
  const pairs = [
    [FakeEnclave, Enclave, ["scriptExec", "failNext"]],
    [FakeSandbox, SandboxResource, []],
    [FakeWorkspace, WorkspaceResource, []],
  ];
  for (const [fakeCls, realCls, extra] of pairs) {
    for (const name of methods(fakeCls)) {
      if (extra.includes(name)) continue;
      assert.equal(
        typeof realCls.prototype[name],
        "function",
        `${fakeCls.name}.${name} is missing on ${realCls.name}`,
      );
    }
  }
  for (const name of ["info", "sandbox"]) {
    assert.ok(methods(FakeEnclave).includes(name));
  }
});
