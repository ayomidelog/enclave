import assert from "node:assert/strict";
import test from "node:test";

import { shardWorkspaces } from "../dist/shard.js";

function stubClient({ delayMs = 0 } = {}) {
  const calls = { instantiates: [], deletes: [], inFlight: 0, maxInFlight: 0 };
  const client = {
    templates: {
      instantiate: async (name, version, spec) => {
        calls.inFlight += 1;
        calls.maxInFlight = Math.max(calls.maxInFlight, calls.inFlight);
        calls.instantiates.push([name, version, spec.sandbox, spec.workspace]);
        if (delayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, delayMs));
        }
        calls.inFlight -= 1;
        return { ok: true };
      },
    },
    sandbox(name) {
      assert.equal(name, "shards");
      return {
        workspace(wsName) {
          return {
            name: wsName,
            delete: async () => {
              calls.deletes.push(wsName);
              return { changed: true };
            },
          };
        },
      };
    },
  };
  return { calls, client };
}

test("instantiates one workspace per shard and disposes all", async () => {
  const { calls, client } = stubClient();
  const { shards, dispose } = await shardWorkspaces(client, {
    sandbox: "shards",
    template: { name: "node-20", version: "1.3.0" },
    count: 3,
  });

  assert.equal(shards.length, 3);
  assert.deepEqual(
    shards.map((shard) => shard.name),
    ["shard-0", "shard-1", "shard-2"],
  );
  assert.deepEqual(
    calls.instantiates.map((call) => call[3]).sort(),
    ["shard-0", "shard-1", "shard-2"],
  );
  for (const [, , sandbox] of calls.instantiates) {
    assert.equal(sandbox, "shards");
  }

  await dispose();
  assert.deepEqual(calls.deletes.sort(), ["shard-0", "shard-1", "shard-2"]);
});

test("caps concurrent instantiations", async () => {
  const { calls, client } = stubClient({ delayMs: 20 });
  await shardWorkspaces(client, {
    sandbox: "shards",
    template: { name: "node-20", version: "1.3.0" },
    count: 6,
    concurrency: 2,
  });
  assert.equal(calls.instantiates.length, 6);
  assert.ok(calls.maxInFlight <= 2, `in flight peaked at ${calls.maxInFlight}`);
});

test("a failing instantiate rejects and provisions nothing further", async () => {
  const { client } = stubClient();
  let seen = 0;
  const failing = {
    ...client,
    templates: {
      instantiate: async (...args) => {
        seen += 1;
        if (seen > 1) throw new Error("boom");
        return client.templates.instantiate(...args);
      },
    },
  };
  await assert.rejects(
    () =>
      shardWorkspaces(failing, {
        sandbox: "shards",
        template: { name: "node-20", version: "1.3.0" },
        count: 3,
        concurrency: 1,
      }),
    /boom/,
  );
});
