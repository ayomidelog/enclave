import assert from "node:assert/strict";
import test from "node:test";

import { agentTools, toLangChainTools, toVercelTools } from "../dist/index.js";

function fakeWorkspace(log) {
  return {
    async exec(argv, options) {
      log.push(["exec", argv, options]);
      return { exitCode: 0, stdout: Buffer.from("out hunter2"), stderr: Buffer.from("") };
    },
    files: {
      async read(path) {
        log.push(["read", path]);
        return Buffer.from("file-body");
      },
      async write(path, content) {
        log.push(["write", path, content.toString()]);
        return { bytes_written: content.length };
      },
      async list(path, recursive) {
        log.push(["list", path, recursive]);
        return [];
      },
    },
    snapshots: {
      async create(name) {
        log.push(["snapshot", name]);
        return { name: name ?? "auto" };
      },
      async restore(name) {
        log.push(["restore", name]);
        return { restored: name };
      },
    },
  };
}

function byName(tools) {
  return Object.fromEntries(tools.map((tool) => [tool.name, tool]));
}

test("agentTools gate exec and shape text output", async () => {
  const log = [];
  const tools = byName(
    agentTools(fakeWorkspace(log), {
      commandPolicy: { allow: ["echo"] },
      truncate: { maxBytes: 40 },
      secrets: ["hunter2"],
    }),
  );
  const out = await tools.exec.run({ argv: ["echo", "hi"] });
  assert.ok(out.includes("exit_code=0"));
  assert.ok(!out.includes("hunter2"));
  assert.ok(out.includes("[REDACTED]") || Buffer.byteLength(out) <= 40);
  await assert.rejects(() => tools.exec.run({ argv: ["rm", "-rf", "/"] }), /denied/);
  assert.equal(await tools.read_file.run({ path: "a.txt" }), "file-body");
  assert.deepEqual(
    log.map((entry) => entry[0]),
    ["exec", "read"],
  );
});

test("agentTools pass file and snapshot calls through", async () => {
  const log = [];
  const tools = byName(agentTools(fakeWorkspace(log)));
  assert.equal(await tools.write_file.run({ path: "a.txt", content: "hi" }), "written");
  await tools.list_files.run({ path: "/", recursive: true });
  await tools.snapshot.run({ name: "s1" });
  await tools.restore.run({ snapshot: "s1" });
  assert.deepEqual(
    log.map((entry) => entry[0]),
    ["write", "list", "snapshot", "restore"],
  );
});

test("shims wrap definitions with injected factories", async () => {
  const log = [];
  const tools = agentTools(fakeWorkspace(log));
  const vercel = toVercelTools(tools, (options) => ({ kind: "vercel", ...options }));
  assert.deepEqual(Object.keys(vercel).sort(), [
    "exec",
    "list_files",
    "read_file",
    "restore",
    "snapshot",
    "write_file",
  ]);
  assert.equal(vercel.exec.description, "Run a command in the workspace and return its captured output.");
  assert.deepEqual(vercel.exec.inputSchema.required, ["argv"]);
  const text = await vercel.exec.execute({ argv: ["echo", "hi"] });
  assert.ok(text.includes("exit_code=0"));

  const langchain = toLangChainTools(tools, (options) => ({ kind: "langchain", ...options }));
  assert.equal(langchain.length, 6);
  assert.equal(langchain[0].name, "exec");
  assert.equal(await langchain[1].func({ path: "a.txt" }), "file-body");
});
