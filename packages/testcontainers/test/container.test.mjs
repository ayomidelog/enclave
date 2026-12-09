import assert from "node:assert/strict";
import test from "node:test";

import { EnclaveContainer } from "../dist/index.js";

function fakeEnclave(log) {
  return {
    sandbox(name) {
      log.push(["use-sandbox", name]);
      return {
        async ensure(spec) {
          log.push(["sandbox", spec]);
        },
        workspace(workspace) {
          return {
            async ensure(spec) {
              log.push(["ensure", workspace, spec]);
            },
            async delete() {
              log.push(["delete", workspace]);
            },
            async exec(argv, options) {
              log.push(["exec", argv, options]);
              return { exitCode: 0, stdout: Buffer.from("ok"), stderr: Buffer.from("") };
            },
          };
        },
      };
    },
  };
}

test("lifecycle maps builder options", async () => {
  const log = [];
  const container = new EnclaveContainer(fakeEnclave(log), "tc", "web")
    .withEnv("PORT", "8080")
    .withExposedPorts(8080)
    .withCommand("/bin/sh", "-c", "serve")
    .withMemoryMb(512);
  await container.start();
  const result = await container.exec(["/bin/cat", "/home/app"]);
  assert.equal(result.exitCode, 0);
  await container.stop();
  assert.deepEqual(
    log.map((entry) => entry[0]),
    ["use-sandbox", "sandbox", "ensure", "exec", "exec", "delete"],
  );
  assert.deepEqual(log[1][1], { suite: "bookworm" });
  assert.deepEqual(log[2][2], { ports: ["8080"], limits: { memoryMb: 512 } });
  assert.deepEqual(log[3][2], { env: { PORT: "8080" } });
});

test("explicit exec env wins over container env", async () => {
  const log = [];
  const container = new EnclaveContainer(fakeEnclave(log)).withEnv("PORT", "8080");
  await container.start();
  await container.exec(["env"], { env: { PORT: "9090" } });
  await container.stop();
  assert.deepEqual(log[3][2], { env: { PORT: "9090" } });
});

test("workspace before start raises", async () => {
  const container = new EnclaveContainer(fakeEnclave([]));
  assert.throws(() => container.startedWorkspace(), /not started/);
});
