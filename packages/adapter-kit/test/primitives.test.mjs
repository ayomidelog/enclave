import assert from "node:assert/strict";
import test from "node:test";

import {
  CommandDeniedError,
  OutputTooLargeError,
  checkCommand,
  enforceOutputLimit,
  redactSecrets,
  startLeaseRenewal,
  throwIfAborted,
  toolNamed,
  truncateExecResult,
  truncateText,
  withAbort,
  withLease,
  workspaceTools,
} from "../dist/index.js";

test("truncateText keeps head and tail under budget", () => {
  const text = `${"h".repeat(1000)}\n${"t".repeat(1000)}`;
  const cut = truncateText(text, { maxBytes: 200 });
  assert.ok(Buffer.byteLength(cut) <= 200);
  assert.ok(cut.startsWith("h".repeat(100)));
  assert.ok(cut.endsWith("t".repeat(10)));
  assert.ok(cut.includes("truncated"));
  assert.equal(truncateText("short", { maxBytes: 200 }), "short");
});

test("truncateExecResult flags cuts", () => {
  const big = "x".repeat(1000);
  const result = truncateExecResult({ exitCode: 1, stdout: big, stderr: "err" }, { maxBytes: 100 });
  assert.equal(result.exitCode, 1);
  assert.equal(result.truncated, true);
  assert.ok(result.stdout.includes("truncated"));
  assert.equal(result.stderr, "err");
});

test("checkCommand enforces allow and deny lists", () => {
  checkCommand(["ls", "-la"], { allow: ["ls"] });
  checkCommand(["/bin/ls"], { allow: ["ls"] });
  assert.throws(() => checkCommand(["rm", "-rf"], { allow: ["ls"] }), CommandDeniedError);
  assert.throws(() => checkCommand(["ls"], { deny: ["ls"] }), CommandDeniedError);
  assert.throws(() => checkCommand(["/bin/rm"], { deny: ["rm"] }), CommandDeniedError);
  assert.throws(() => checkCommand([], {}), CommandDeniedError);
});

test("redactSecrets replaces longest first and skips empties", () => {
  assert.equal(redactSecrets("a hunter2 b", ["hunter2"]), "a [REDACTED] b");
  assert.equal(redactSecrets("abc", ["bc", "abc"]), "[REDACTED]");
  assert.equal(redactSecrets("abc", ["", "bc"]), "a[REDACTED]");
});

test("enforceOutputLimit throws past the cap", () => {
  enforceOutputLimit(10, 10);
  assert.throws(() => enforceOutputLimit(11, 10), OutputTooLargeError);
});

test("withAbort bridges a signal onto task cancellation", async () => {
  const controller = new AbortController();
  let cancelled = 0;
  const task = new Promise(() => {});
  const bridged = withAbort(task, controller.signal, async () => {
    cancelled += 1;
  });
  controller.abort(new Error("stop"));
  await assert.rejects(() => bridged, /stop/);
  assert.equal(cancelled, 1);

  const early = new AbortController();
  early.abort(new Error("already"));
  await assert.rejects(() => withAbort(Promise.resolve(1), early.signal, () => {}), /already/);

  const idle = new AbortController();
  assert.equal(await withAbort(Promise.resolve(7), idle.signal, () => {}), 7);
  assert.throws(() => throwIfAborted(early.signal), /already/);
});

test("workspaceTools validate args and delegate to the workspace", async () => {
  const calls = [];
  const tools = workspaceTools({
    async exec(argv, options) {
      calls.push(["exec", argv, options]);
      return { exitCode: 0, stdout: Buffer.from("out"), stderr: Buffer.from("") };
    },
    async readFile(path) {
      calls.push(["read", path]);
      return Buffer.from("content");
    },
    async writeFile(path, content) {
      calls.push(["write", path, content.toString()]);
    },
    async listFiles(path, recursive) {
      calls.push(["list", path, recursive]);
      return [];
    },
    async createSnapshot(name) {
      calls.push(["snapshot", name]);
      return { name };
    },
    async restoreSnapshot(name) {
      calls.push(["restore", name]);
      return { name };
    },
  });
  assert.deepEqual(
    tools.map((tool) => tool.name),
    ["exec", "read_file", "write_file", "list_files", "snapshot", "restore"],
  );
  for (const tool of tools) {
    assert.equal(tool.inputSchema.type, "object");
    assert.ok(typeof tool.description === "string" && tool.description.length > 0);
  }
  const exec = toolNamed(tools, "exec");
  assert.deepEqual(exec.inputSchema.required, ["argv"]);
  await exec.run({ argv: ["echo", "hi"], cwd: "/home", timeout_ms: 1000 });
  assert.equal(await toolNamed(tools, "read_file").run({ path: "a.txt" }), "content");
  assert.equal(
    await toolNamed(tools, "write_file").run({ path: "a.txt", content: "hi" }),
    "written",
  );
  await assert.rejects(() => exec.run({ argv: "nope" }), /array of strings/);
  await assert.rejects(() => toolNamed(tools, "read_file").run({}), /non-empty/);
  assert.throws(() => toolNamed(tools, "bogus"), /unknown tool/);
  assert.equal(calls.length, 3);
});

test("withLease releases on success and on failure", async () => {
  const log = [];
  const leases = {
    async acquireBound() {
      log.push("acquire");
      return {
        lease: { lease_id: "lease-1" },
        leaseId: "lease-1",
        async release() {
          log.push("release");
        },
      };
    },
    async renew() {
      log.push("renew");
      return { lease_id: "lease-1" };
    },
  };
  assert.equal(
    await withLease(leases, { target: "w:1" }, async (lease) => {
      assert.equal(lease.leaseId, "lease-1");
      return 42;
    }),
    42,
  );
  await assert.rejects(() =>
    withLease(leases, { target: "w:1" }, async () => {
      throw new Error("boom");
    }),
  );
  assert.deepEqual(log, ["acquire", "release", "acquire", "release"]);

  const stop = startLeaseRenewal(leases, { leaseId: "lease-1" }, { ttlMs: 90, intervalMs: 20 });
  await new Promise((resolve) => setTimeout(resolve, 60));
  stop();
  assert.ok(log.includes("renew"));
});

test("truncateText holds the budget at every size without splitting code points", () => {
  const text = `${"héllo-🌍-".repeat(40)}${"tail-🌍-".repeat(40)}`;
  for (const maxBytes of [10, 29, 30, 31, 64, 100, 800]) {
    const cut = truncateText(text, { maxBytes });
    assert.ok(Buffer.byteLength(cut) <= maxBytes, `over budget at ${maxBytes}: ${cut.length}`);
    if (maxBytes >= 64) {
      assert.ok(cut.includes("truncated"));
    }
    assert.ok(!cut.includes("�"), `split code point at ${maxBytes}`);
  }
});
