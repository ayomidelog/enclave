import assert from "node:assert/strict";
import test from "node:test";

import { PoolExhaustedError, WorkspacePool } from "../dist/index.js";

function hooks(log) {
  let next = 0;
  return {
    async create() {
      next += 1;
      log.push(`create:${next}`);
      return { id: next, clean: true };
    },
    async reset(entry) {
      log.push(`reset:${entry.id}`);
      entry.clean = true;
    },
    async destroy(entry) {
      log.push(`destroy:${entry.id}`);
    },
  };
}

function leases(log) {
  let next = 0;
  return {
    async acquireBound(spec) {
      next += 1;
      log.push(`lease:${JSON.stringify(spec["target"])}`);
      return {
        lease: { lease_id: `lease-${next}` },
        leaseId: `lease-${next}`,
        async release() {
          log.push("release");
        },
      };
    },
  };
}

test("checkout reuses a checked-in entry and resets it", async () => {
  const log = [];
  const pool = new WorkspacePool({ ...hooks(log), targetSize: 1, maxSize: 2 });
  await pool.start();
  const first = await pool.checkout();
  assert.equal(first.workspace.id, 1);
  first.workspace.clean = false;
  await first.release();
  const second = await pool.checkout();
  assert.equal(second.workspace.id, 1);
  assert.equal(second.workspace.clean, true);
  await second.release();
  await pool.stop();
  assert.deepEqual(log, ["create:1", "reset:1", "reset:1", "destroy:1"]);
  assert.equal(pool.stats().checkouts, 2);
  assert.equal(pool.stats().created, 1);
});

test("checkout holds and releases a bound lease", async () => {
  const log = [];
  const pool = new WorkspacePool({
    ...hooks(log),
    targetSize: 0,
    maxSize: 1,
    leases: leases(log),
    leaseTarget: (entry) => ({ workspace: `ws-${entry.id}` }),
  });
  const handle = await pool.checkout();
  assert.ok(handle.lease !== undefined);
  await handle.release();
  await pool.stop();
  assert.deepEqual(log, [
    "create:1",
    'lease:{"workspace":"ws-1"}',
    "reset:1",
    "release",
    "destroy:1",
  ]);
});

test("a refused lease fails checkout without leaking the entry", async () => {
  const log = [];
  const pool = new WorkspacePool({
    ...hooks(log),
    targetSize: 1,
    maxSize: 1,
    leases: {
      async acquireBound() {
        throw new Error("lease refused");
      },
    },
    leaseTarget: (entry) => ({ workspace: `ws-${entry.id}` }),
  });
  await pool.start();
  await assert.rejects(() => pool.checkout(), /lease refused/);
  assert.equal(pool.stats().size, 1);
  await pool.stop();
  assert.deepEqual(log, ["create:1", "destroy:1"]);
});

test("checkout waits for capacity and times out", async () => {
  const log = [];
  const pool = new WorkspacePool({ ...hooks(log), targetSize: 0, maxSize: 1, acquireTimeoutMs: 20 });
  const held = await pool.checkout();
  await assert.rejects(() => pool.checkout(), PoolExhaustedError);
  await held.release();
  const again = await pool.checkout();
  assert.equal(again.workspace.id, 1);
  await again.release();
  await pool.stop();
});

test("recycle policy destroys entries after their use budget", async () => {
  const log = [];
  const pool = new WorkspacePool({
    ...hooks(log),
    targetSize: 0,
    maxSize: 2,
    recycleAfterUses: 2,
  });
  for (let round = 0; round < 3; round += 1) {
    const handle = await pool.checkout();
    await handle.release();
  }
  await pool.stop();
  assert.deepEqual(log, [
    "create:1",
    "reset:1",
    "reset:1",
    "destroy:1",
    "create:2",
    "reset:2",
    "destroy:2",
  ]);
});

test("a failed reset destroys the entry and surfaces the error", async () => {
  const pool = new WorkspacePool({
    ...(function () {
      const base = hooks([]);
      return {
        ...base,
        async reset() {
          throw new Error("reset broke");
        },
      };
    })(),
    targetSize: 0,
    maxSize: 1,
  });
  const handle = await pool.checkout();
  await assert.rejects(() => handle.release(), /reset broke/);
  assert.equal(pool.stats().size, 0);
  await pool.stop();
});

test("stats report checkout latency percentiles", async () => {
  const pool = new WorkspacePool({ ...hooks([]), targetSize: 2, maxSize: 2 });
  await pool.start();
  for (let round = 0; round < 5; round += 1) {
    const handle = await pool.checkout();
    await handle.release();
  }
  const stats = await pool.stats();
  assert.equal(stats.checkouts, 5);
  assert.ok(stats.checkoutP50Ms >= 0);
  assert.ok(stats.checkoutP95Ms >= stats.checkoutP50Ms);
  await pool.stop();
});
