import assert from "node:assert/strict";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { captureFailureArtifacts } from "../dist/index.js";

function stubClient(overrides = {}) {
  const workspace = {
    logs: async () => ({ entries: ["boom"] }),
    stats: async () => ({ cpu_ms: 7 }),
    processes: async () => [{ pid: 42 }],
    ...overrides,
  };
  return {
    info: async () => ({ daemon_version: "2.5.0" }),
    sandbox: () => ({ workspace: () => workspace }),
  };
}

test("collects logs, stats, and the process list into a directory", async () => {
  const dir = await mkdtemp(join(tmpdir(), "enclave-artifacts-"));
  const written = await captureFailureArtifacts(stubClient(), "demo", "app", dir);
  assert.equal(written.length, 4);
  assert.deepEqual(JSON.parse(await readFile(join(dir, "logs.json"), "utf8")), {
    entries: ["boom"],
  });
  assert.deepEqual(JSON.parse(await readFile(join(dir, "stats.json"), "utf8")), {
    cpu_ms: 7,
  });
  assert.deepEqual(JSON.parse(await readFile(join(dir, "processes.json"), "utf8")), [
    { pid: 42 },
  ]);
  assert.deepEqual(JSON.parse(await readFile(join(dir, "info.json"), "utf8")), {
    daemon_version: "2.5.0",
  });
});

test("records per-artifact failures without dropping the rest", async () => {
  const dir = await mkdtemp(join(tmpdir(), "enclave-artifacts-"));
  const client = stubClient({
    processes: async () => {
      throw new Error("processes unavailable");
    },
  });
  const written = await captureFailureArtifacts(client, "demo", "app", dir);
  assert.equal(written.length, 3);
  const detail = await readFile(join(dir, "processes.json.error"), "utf8");
  assert.match(detail, /processes unavailable/);
  assert.deepEqual(JSON.parse(await readFile(join(dir, "logs.json"), "utf8")), {
    entries: ["boom"],
  });
});
