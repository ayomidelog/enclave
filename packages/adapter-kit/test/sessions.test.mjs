import assert from "node:assert/strict";
import test from "node:test";

import { SessionMapper } from "../dist/index.js";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test("sessions are stable per id and distinct across ids", async () => {
  const log = [];
  const mapper = new SessionMapper({
    async create(id) {
      log.push(`create:${id}`);
      return { id };
    },
    async destroy(entry, id) {
      log.push(`destroy:${id}`);
    },
  });
  const first = await mapper.session("chat-1");
  const again = await mapper.session("chat-1");
  assert.equal(first, again);
  const other = await mapper.session("chat-2");
  assert.notEqual(other, first);
  assert.deepEqual(mapper.ids().sort(), ["chat-1", "chat-2"]);
  assert.equal(await mapper.close("chat-1"), true);
  assert.equal(await mapper.close("chat-1"), false);
  await mapper.stop();
  assert.deepEqual(log, ["create:chat-1", "create:chat-2", "destroy:chat-1", "destroy:chat-2"]);
});

test("concurrent creation for one id builds once", async () => {
  let builds = 0;
  const mapper = new SessionMapper({
    async create(id) {
      builds += 1;
      await sleep(10);
      return { id };
    },
    async destroy() {},
  });
  const [first, second] = await Promise.all([mapper.session("race"), mapper.session("race")]);
  assert.equal(first, second);
  assert.equal(builds, 1);
  await mapper.stop();
});

test("idle sessions expire and release their lease", async () => {
  const log = [];
  const mapper = new SessionMapper({
    idleMs: 20,
    sweepMs: 5,
    async create(id) {
      return { id };
    },
    async destroy(entry, id) {
      log.push(`destroy:${id}`);
    },
    leases: {
      async acquireBound() {
        log.push("lease");
        return {
          lease: { lease_id: "lease-1" },
          leaseId: "lease-1",
          async release() {
            log.push("release");
          },
        };
      },
    },
    leaseTarget: (entry, id) => ({ workspace: id }),
  });
  await mapper.session("short");
  await sleep(60);
  assert.deepEqual(log, ["lease", "release", "destroy:short"]);
  assert.equal(mapper.has("short"), false);
  await mapper.stop();
});

test("session ids are validated", async () => {
  const mapper = new SessionMapper({
    async create(id) {
      return { id };
    },
    async destroy() {},
  });
  await assert.rejects(() => mapper.session(""), /1-128/);
  await assert.rejects(() => mapper.session("no spaces"), /may only contain/);
  await mapper.stop();
});
