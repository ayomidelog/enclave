import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  allowRule,
  Enclave,
  EnclaveConnectionError,
  EnclaveError,
  exampleBundle,
  isRetryable,
  SpawnedEnclave,
  withRetry,
  workspaceBundle,
} from "../dist/esm/index.js";

async function mockDaemon(handler, upgrade) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-sdk-"));
  const socketPath = path.join(directory, "manager.sock");
  const server = http.createServer(handler);
  const upgraded = new Set();
  if (upgrade !== undefined) {
    server.on("upgrade", (request, socket, head) => {
      upgraded.add(socket);
      socket.on("close", () => upgraded.delete(socket));
      upgrade(request, socket, head);
    });
  }
  await new Promise((resolve) => server.listen(socketPath, resolve));
  return {
    socketPath,
    close: async () => {
      for (const socket of upgraded) socket.destroy();
      await new Promise((resolve) => server.close(resolve));
      await fs.rm(directory, { recursive: true, force: true });
    },
  };
}

function envelope(request, status, data, operationId = "op-test") {
  request.res.writeHead(status, { "content-type": "application/json" });
  request.res.end(JSON.stringify({ schema_version: 1, ok: true, operation_id: operationId, data }));
}

function failure(request, status, error) {
  request.res.writeHead(status, { "content-type": "application/json" });
  request.res.end(
    JSON.stringify({ schema_version: 1, ok: false, operation_id: "op-error", error }),
  );
}

async function body(request) {
  const chunks = [];
  for await (const chunk of request.req) chunks.push(chunk);
  return Buffer.concat(chunks);
}

test("connects and ensures sandboxes and workspaces", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push({
      method: request.method,
      url: request.url,
      payload: payload.toString(),
      project: request.headers["enclave-project"],
    });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "PUT" && request.url === "/v1/sandboxes/demo") {
      envelope({ res: response }, 200, {
        sandbox: { id: "demo-1", name: "demo", status: "running" },
        changed: true,
        changes: [{ field: "sandbox", applied: "create" }],
      });
      return;
    }
    if (request.method === "PUT" && request.url === "/v1/sandboxes/demo/workspaces/app") {
      envelope({ res: response }, 200, {
        workspace: { id: "app-1", sandbox_id: "demo-1", name: "app", status: "running" },
        changed: true,
        changes: [{ field: "workspace", applied: "create" }],
      });
      return;
    }
    failure({ res: response }, 404, {
      code: "PATH_NOT_FOUND",
      message: "not found",
      retryable: false,
    });
  });

  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const sandbox = enc.sandbox("demo");
    const ensured = await sandbox.ensure({ suite: "bookworm" });
    assert.equal(ensured.changed, true);
    assert.equal(ensured.value.name, "demo");

    const workspace = await sandbox.workspace("app").ensure({ limits: { memoryMb: 256 } });
    assert.equal(workspace.value.status, "running");
    const ensureCall = seen.find((entry) => entry.url.endsWith("/workspaces/app"));
    assert.match(ensureCall.payload, /"memory_mb":256/);
  } finally {
    await daemon.close();
  }
});

test("execs with env and decodes output", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push({ method: request.method, url: request.url, payload: payload.toString() });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/sandboxes/demo/workspaces/app/exec") {
      envelope({ res: response }, 200, {
        exit_code: 0,
        stdout_base64: Buffer.from("v22\n").toString("base64"),
        stderr_base64: "",
        truncated: false,
        duration_ms: 12,
        effective_cwd: "/home",
      });
      return;
    }
    failure({ res: response }, 404, {
      code: "PATH_NOT_FOUND",
      message: "not found",
      retryable: false,
    });
  });

  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const result = await enc.sandbox("demo").workspace("app").exec(["node", "--version"], {
      env: { NODE_ENV: "test" },
    });
    assert.equal(result.exitCode, 0);
    assert.equal(result.stdout.toString(), "v22\n");
    const execCall = seen.find((entry) => entry.url.endsWith("/workspaces/app/exec"));
    assert.match(execCall.payload, /"env":\{"NODE_ENV":"test"\}/);
  } finally {
    await daemon.close();
  }
});

test("reads and writes files", async () => {
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "PUT" && request.url.startsWith("/v1/sandboxes/demo/workspaces/app/files")) {
      envelope({ res: response }, 200, { bytes_written: payload.length });
      return;
    }
    if (request.method === "GET" && request.url.startsWith("/v1/sandboxes/demo/workspaces/app/files")) {
      response.writeHead(200, { "content-type": "application/octet-stream" });
      response.end(Buffer.from("file-body"));
      return;
    }
    if (request.method === "GET" && request.url.startsWith("/v1/sandboxes/demo/workspaces/app/ls")) {
      envelope({ res: response }, 200, [
        { name: "notes.md", path: "/home/notes.md", kind: "file", size: 9, mode: 420 },
      ]);
      return;
    }
    failure({ res: response }, 404, {
      code: "PATH_NOT_FOUND",
      message: "not found",
      retryable: false,
    });
  });

  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("demo").workspace("app");
    await ws.files.write("/home/notes.md", Buffer.from("hello"));
    assert.equal((await ws.files.read("/home/notes.md")).toString(), "file-body");
    const entries = await ws.files.list("/home");
    assert.equal(entries[0].name, "notes.md");
  } finally {
    await daemon.close();
  }
});

test("preserves typed error codes and retries only retryable failures", async () => {
  const daemon = await mockDaemon((request, response) => {
    failure({ res: response }, 409, {
      code: "QUEUE_FULL",
      message: "busy",
      retryable: true,
      retry_after_ms: 1,
    });
  });
  try {
    const error = await Enclave.connect({ socketPath: daemon.socketPath }).catch(
      (value) => value,
    );
    assert.ok(error instanceof EnclaveError, `expected EnclaveError, got ${String(error)}`);
    assert.equal(error.code, "QUEUE_FULL");
    assert.equal(isRetryable(error), true);
  } finally {
    await daemon.close();
  }
});

test("streams events and stops at the end of the response", async () => {
  const daemon = await mockDaemon((request, response) => {
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.url.startsWith("/v1/events")) {
      response.writeHead(200, { "content-type": "text/event-stream" });
      response.write(
        'id: 1\nevent: operation_started\ndata: {"seq":1,"type":"operation_started","at":"2026-01-01T00:00:00Z","project":"default","data":{}}\n\n',
      );
      response.write(
        'id: 2\nevent: operation_finished\ndata: {"seq":2,"type":"operation_finished","at":"2026-01-01T00:00:01Z","project":"default","data":{}}\n\n',
      );
      response.end();
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const events = [];
    for await (const event of enc.events({ since: 0 })) events.push(event);
    assert.equal(events.length, 2);
    assert.equal(events[1].type, "operation_finished");
  } finally {
    await daemon.close();
  }
});

test("withRetry repeats a retryable action", async () => {
  let calls = 0;
  const value = await withRetry(async () => {
    calls += 1;
    if (calls === 1) {
      throw new EnclaveError(
        { code: "QUEUE_FULL", message: "busy", retryable: true, retry_after_ms: 1 },
        "op",
      );
    }
    return "ok";
  });
  assert.equal(value, "ok");
  assert.equal(calls, 2);
});

function frame(type, payload) {
  const header = Buffer.alloc(5);
  header[0] = type;
  header.writeUInt32BE(payload.length, 1);
  return Buffer.concat([header, payload]);
}

test("streams exec output and stdin over the framed upgrade", async () => {
  const observed = { resize: undefined };
  const daemon = await mockDaemon(
    (request, response) => {
      if (request.url === "/v1/daemon") {
        envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
        return;
      }
      failure({ res: response }, 404, {
        code: "PATH_NOT_FOUND",
        message: "no",
        retryable: false,
      });
    },
    (request, socket) => {
      assert.equal(request.url, "/v1/sandboxes/demo/workspaces/app/exec/stream");
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: enclave-stream/1\r\n" +
          "Connection: Upgrade\r\nEnclave-Job-Id: job-1\r\n\r\n",
      );
      socket.write(
        frame(
          0x0a,
          Buffer.from(
            JSON.stringify({
              job_id: "job-1",
              sandbox_id: "demo-1",
              workspace_id: "app-1",
              operation_id: "op-test",
              pty: true,
            }),
          ),
        ),
      );
      socket.write(frame(0x01, Buffer.from("first\n")));
      let buffered = Buffer.alloc(0);
      socket.on("data", (chunk) => {
        buffered = Buffer.concat([buffered, chunk]);
        while (buffered.length >= 5) {
          const length = buffered.readUInt32BE(1);
          if (buffered.length < 5 + length) return;
          const type = buffered[0];
          const payload = buffered.subarray(5, 5 + length);
          buffered = buffered.subarray(5 + length);
          if (type === 0x06) {
            observed.resize = JSON.parse(payload.toString());
            continue;
          }
          if (type === 0x03) {
            socket.write(frame(0x01, Buffer.concat([Buffer.from("got:"), payload])));
            socket.write(frame(0x04, Buffer.from(JSON.stringify({ exit_code: 0, duration_ms: 5 }))));
            socket.end();
            return;
          }
        }
      });
    },
  );

  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const stream = await enc
      .sandbox("demo")
      .workspace("app")
      .execStream(["cat"], { pty: true, rows: 30, cols: 90 });
    assert.equal(stream.jobId, "job-1");
    stream.resize(100, 40);
    stream.writeStdin("hello\n");
    const output = [];
    for await (const chunk of stream) output.push(Buffer.from(chunk.data).toString());
    const result = await stream.result;
    assert.deepEqual(output, ["first\n", "got:hello\n"]);
    assert.equal(result.exitCode, 0);
    assert.equal(await stream.meta.then((meta) => meta.workspace_id), "app-1");
    assert.equal(await stream.meta.then((meta) => meta.pty), true);
    assert.deepEqual(observed.resize, { resize: { cols: 100, rows: 40 } });
  } finally {
    await daemon.close();
  }
});

test("sends the selected shared project on requests", async () => {
  const daemon = await mockDaemon((request, response) => {
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.url === "/v1/sandboxes") {
      assert.equal(request.headers["enclave-project"], "alpha");
      envelope({ res: response }, 200, []);
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath, project: "alpha" });
    assert.deepEqual(await enc.sandboxes.list(), []);
  } finally {
    await daemon.close();
  }
});

test("cancels an operation through the client", async () => {
  const daemon = await mockDaemon((request, response) => {
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/operations/op-1/cancel") {
      envelope({ res: response }, 200, {
        operation_id: "op-1",
        kind: "workspace.start",
        state: "cancelled",
        project: "default",
        target: { sandbox: "demo-1", workspace: "app-1" },
        actor: { uid: 0 },
        started_at: "2026-01-01T00:00:00Z",
        finished_at: "2026-01-01T00:00:01Z",
        phases: [],
      });
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const operation = await enc.operations.cancel("op-1");
    assert.equal(operation.operation_id, "op-1");
    assert.equal(operation.state, "cancelled");
  } finally {
    await daemon.close();
  }
});

test("streams a file through the framed upgrade", async () => {
  const daemon = await mockDaemon(
    (request, response) => {
      if (request.url === "/v1/daemon") {
        envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
        return;
      }
      failure({ res: response }, 404, {
        code: "PATH_NOT_FOUND",
        message: "no",
        retryable: false,
      });
    },
    (request, socket) => {
      assert.match(request.url ?? "", /\/files\/stream\?path=%2Fhome%2Fx/);
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: enclave-stream/1\r\n" +
          "Connection: Upgrade\r\nEnclave-Operation-Id: op-stream\r\n\r\n",
      );
      socket.write(
        frame(
          0x0a,
          Buffer.from(JSON.stringify({ stream: "file", path: "/home/x", offset: 0 })),
        ),
      );
      socket.write(frame(0x01, Buffer.from("file-body")));
      socket.write(frame(0x04, Buffer.from(JSON.stringify({ exit_code: 0 }))));
      socket.end();
    },
  );
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const stream = await enc.sandbox("demo").workspace("app").streamFile("/home/x");
    let body = "";
    let exited = false;
    for await (const message of stream) {
      if (message.type === "stdout") body += Buffer.from(message.data).toString();
      if (message.type === "exit") exited = true;
    }
    assert.equal(body, "file-body");
    assert.equal(exited, true);
  } finally {
    await daemon.close();
  }
});

test("manages leases and templates", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push({ method: request.method, url: request.url, payload: payload.toString() });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/stats") {
      envelope({ res: response }, 200, { count: 2, items: [] });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/leases") {
      envelope({ res: response }, 200, { lease_id: "lease-1", holder: "test" });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/leases") {
      envelope({ res: response }, 200, [{ lease_id: "lease-1", holder: "test" }]);
      return;
    }
    if (request.method === "DELETE" && request.url === "/v1/leases/lease-1") {
      envelope({ res: response }, 200, { lease_id: "lease-1", released: true });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/templates") {
      envelope({ res: response }, 200, [{ name: "node", version: "1" }]);
      return;
    }
    if (request.method === "GET" && request.url === "/v1/templates/node/1") {
      envelope({ res: response }, 200, { name: "node", version: "1" });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/templates") {
      envelope({ res: response }, 200, { name: "node", version: "1" });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/templates/node/1/instantiate") {
      envelope({ res: response }, 200, { workspace: { id: "app-1", name: "app" } });
      return;
    }
    if (request.method === "DELETE" && request.url === "/v1/templates/node/1") {
      envelope({ res: response }, 200, { removed: true });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/templates?scope=user") {
      envelope({ res: response }, 200, [{ name: "node", version: "1" }]);
      return;
    }
    if (request.method === "POST" && request.url === "/v1/templates/build") {
      envelope({ res: response }, 200, { name: "node", version: "2" });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/templates/node/1/export") {
      envelope({ res: response }, 200, { name: "node", version: "1", archive: "/tmp/node.tgz" });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/templates/import") {
      envelope({ res: response }, 200, { name: "node", version: "1" });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/templates/fetch") {
      envelope({ res: response }, 200, { name: "node", version: "3" });
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    assert.equal((await enc.stats())["count"], 2);
    const lease = await enc.leases.acquire({ holder: "test", ttlMs: 5000, target: { sandbox: "demo" } });
    assert.equal(lease.lease_id, "lease-1");
    assert.equal((await enc.leases.list())[0].lease_id, "lease-1");
    await enc.leases.release("lease-1");
    const template = await enc.templates.build({ sandbox: "demo", workspace: "app", name: "node" });
    assert.equal(template.name, "node");
    assert.equal((await enc.templates.list())[0].version, "1");
    assert.equal((await enc.templates.get("node", "1")).version, "1");
    await enc.templates.instantiate("node", "1", { sandbox: "demo", workspace: "app-copy" });
    await enc.templates.remove("node", "1");
    assert.equal((await enc.templates.list("user"))[0].version, "1");
    assert.equal(
      (await enc.templates.buildFile({ sandbox: "demo", template: "[template]\nname=\"node\"" })).version,
      "2",
    );
    const exported = await enc.templates.exportTemplate("node", "1", { output: "/tmp/node.tgz" });
    assert.equal(exported.archive, "/tmp/node.tgz");
    assert.equal((await enc.templates.importTemplate({ archive: "/tmp/node.tgz" })).name, "node");
    assert.equal((await enc.templates.fetch({ url: "https://x/node.tgz" })).version, "3");
    await enc.templates.fetch({ git: "https://x/node.git", rev: "main", digest: "sha256:ab" });
    assert.ok(seen.some((entry) => entry.url === "/v1/leases" && entry.payload.includes("\"ttl_ms\":5000")));
    assert.ok(seen.some((entry) => entry.url.endsWith("/instantiate")));
    const fetched = seen.filter((entry) => entry.url === "/v1/templates/fetch");
    assert.ok(fetched[0].payload.includes("https://x/node.tgz"));
    assert.ok(fetched[1].payload.includes("\"digest\":\"sha256:ab\""));
  } finally {
    await daemon.close();
  }
});

test("reads processes and manages jobs", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push({ method: request.method, url: request.url, payload: payload.toString() });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/sandboxes/demo/workspaces/app/clone") {
      envelope({ res: response }, 200, { workspace: { id: "copy-1", name: "copy" } });
      return;
    }
    if (request.method === "GET" && request.url.startsWith("/v1/sandboxes/demo/workspaces/app/processes?tree=true")) {
      envelope({ res: response }, 200, [{ pid: 42, state: "S", children: [] }]);
      return;
    }
    if (request.method === "GET" && request.url === "/v1/sandboxes/demo/workspaces/app/processes/42") {
      envelope({ res: response }, 200, { pid: 42, state: "S" });
      return;
    }
    if (request.method === "POST" && request.url.endsWith("/processes/42/signal")) {
      envelope({ res: response }, 200, { pid: 42, signaled: true });
      return;
    }
    if (request.method === "POST" && request.url.endsWith("/processes/42/kill")) {
      envelope({ res: response }, 200, { pid: 42, killed: true });
      return;
    }
    if (request.method === "POST" && request.url.endsWith("/processes/kill-all")) {
      envelope({ res: response }, 200, { signaled: 1, killed: 0, remaining: 0 });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/sandboxes/demo/workspaces/app/jobs") {
      envelope({ res: response }, 200, [{ id: "job-1", status: "running" }]);
      return;
    }
    if (request.method === "POST" && request.url.endsWith("/jobs/job-1/cancel")) {
      envelope({ res: response }, 200, { job_id: "job-1", cancelled: true });
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("demo").workspace("app");
    assert.equal((await ws.clone("copy", { fromSnapshot: "snap-1", quiesce: true }))["workspace"]["id"], "copy-1");
    const cloneCall = seen.find((entry) => entry.url.endsWith("/workspaces/app/clone"));
    assert.deepEqual(JSON.parse(cloneCall.payload), {
      as: "copy",
      from_snapshot: "snap-1",
      quiesce: true,
    });
    assert.equal((await ws.processes({ tree: true }))[0]["state"], "S");
    assert.equal((await ws.process(42))["pid"], 42);
    await ws.signalProcess(42, "TERM");
    await ws.killProcess(42);
    assert.equal((await ws.killAllProcesses(100))["remaining"], 0);
    assert.equal((await ws.jobs())[0]["id"], "job-1");
    await ws.cancelJob("job-1");
    assert.ok(seen.some((entry) => entry.url.endsWith("/processes/42/signal")));
  } finally {
    await daemon.close();
  }
});

test("waitReady returns once the daemon reports ready", async () => {
  let calls = 0;
  const daemon = await mockDaemon((request, response) => {
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "test" });
    } else {
      calls += 1;
      envelope({ res: response }, 200, { ready: true });
    }
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    await enc.waitReady(2000);
    assert.equal(calls, 1);
  } finally {
    await daemon.close();
  }
});

test("waitReady surfaces a draining daemon instead of waiting", async () => {
  const daemon = await mockDaemon((request, response) => {
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "test" });
    } else {
      failure({ res: response }, 503, {
        code: "DAEMON_DRAINING",
        message: "draining",
        retryable: false,
      });
    }
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const error = await enc.waitReady(2000).catch((value) => value);
    assert.ok(error instanceof EnclaveError, `expected EnclaveError, got ${String(error)}`);
    assert.equal(error.code, "DAEMON_DRAINING");
  } finally {
    await daemon.close();
  }
});

test("spawn fails cleanly when the binary is missing", async () => {
  const error = await SpawnedEnclave.spawn({
    binary: "/nonexistent/enclave-binary",
    sudo: false,
    timeoutMs: 2000,
  }).catch((value) => value);
  assert.ok(
    error instanceof EnclaveConnectionError,
    `expected EnclaveConnectionError, got ${String(error)}`,
  );
});

test("spawn fails cleanly when the daemon exits early", async () => {
  const error = await SpawnedEnclave.spawn({
    binary: "/bin/false",
    sudo: false,
    timeoutMs: 2000,
  }).catch((value) => value);
  assert.ok(
    error instanceof EnclaveConnectionError,
    `expected EnclaveConnectionError, got ${String(error)}`,
  );
});

test("manages snapshots, network policy, and bound leases", async () => {
  const seen = [];
  const daemon = await mockDaemon((request, response) => {
    seen.push(`${request.method} ${request.url}`);
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "test" });
    } else if (request.method === "DELETE" && request.url === "/v1/sandboxes/demo/workspaces/app/snapshots/snap-1") {
      envelope({ res: response }, 200, { deleted: true });
    } else if (request.method === "GET" && request.url === "/v1/sandboxes/demo/workspaces/app/network") {
      envelope({ res: response }, 200, { default: "allow" });
    } else if (request.method === "PUT" && request.url === "/v1/sandboxes/demo/workspaces/app/network") {
      envelope({ res: response }, 200, { default: "deny" });
    } else if (request.method === "POST" && request.url === "/v1/leases") {
      envelope({ res: response }, 200, { lease_id: "lease-1" });
    } else if (request.method === "DELETE" && request.url === "/v1/leases/lease-1") {
      envelope({ res: response }, 200, { lease_id: "lease-1", released: true });
    } else {
      failure({ res: response }, 404, { code: "NOT_FOUND", message: "no", retryable: false });
    }
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("demo").workspace("app");
    await ws.snapshots.delete("snap-1");
    assert.equal((await ws.network())["default"], "allow");
    assert.equal((await ws.setNetwork({ default: "deny" }))["default"], "deny");
    const lease = await enc.leases.acquireBound({ target: { sandbox: "demo" } });
    assert.equal(lease.leaseId, "lease-1");
    assert.equal((await lease.release())["released"], true);
    assert.ok(seen.includes("DELETE /v1/sandboxes/demo/workspaces/app/snapshots/snap-1"));
    assert.ok(seen.includes("GET /v1/sandboxes/demo/workspaces/app/network"));
    assert.ok(seen.includes("PUT /v1/sandboxes/demo/workspaces/app/network"));
    assert.ok(seen.includes("POST /v1/leases"));
    assert.ok(seen.includes("DELETE /v1/leases/lease-1"));
  } finally {
    await daemon.close();
  }
});

test("waitFor reports progress until the operation finishes", async () => {
  let calls = 0;
  const daemon = await mockDaemon((request, response) => {
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "test" });
    } else {
      calls += 1;
      const done = calls >= 3;
      envelope({ res: response }, 200, {
        operation_id: "op-1",
        kind: "workspace.start",
        state: done ? "succeeded" : "running",
        project: "default",
        target: {},
        actor: { uid: 0 },
        started_at: "2026-01-01T00:00:00Z",
        phases: done ? [{ name: "a", ms: 1 }, { name: "b", ms: 1 }] : [{ name: "a", ms: 1 }],
      });
    }
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const seen = [];
    const operation = await enc.operations.waitFor("op-1", {
      pollMs: 5,
      onProgress: (op) => seen.push(op.phases.length),
    });
    assert.equal(operation.state, "succeeded");
    assert.deepEqual(seen, [1, 2]);
  } finally {
    await daemon.close();
  }
});

test("shutdownProject sends mode, timeout, and wait", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    seen.push({ url: request.url, body: (await body({ req: request })).toString("utf8") });
    envelope({ res: response }, 200, { project: "default", results: [], remaining: [] });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const result = await enc.shutdownProject({ mode: "pause", waitForLeasesMs: 1000 });
    assert.deepEqual(result.remaining, []);
    const call = seen.find((entry) => entry.url === "/v1/project/shutdown");
    assert.deepEqual(JSON.parse(call.body), {
      mode: "pause",
      timeout_ms: 60_000,
      wait: true,
      wait_for_leases_ms: 1000,
    });
  } finally {
    await daemon.close();
  }
});

test("clones many workspaces with partial-keep and limits", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    seen.push({
      method: request.method,
      url: request.url,
      payload: (await body({ req: request })).toString("utf8"),
    });
    envelope({ res: response }, 200, { workspaces: [{ id: "a-1", name: "a" }] });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("demo").workspace("app");
    await ws.cloneMany(["a", "b"], {
      quiesce: true,
      keepPartial: true,
      limits: { memory_mb: 128 },
    });
    const call = seen.find((entry) => entry.url.endsWith("/workspaces/app/clone"));
    assert.equal(call.method, "POST");
    assert.deepEqual(JSON.parse(call.payload), {
      names: ["a", "b"],
      quiesce: true,
      keep_partial: true,
      limits: { memory_mb: 128 },
    });
    await ws.clone("solo");
    const bare = seen.filter((entry) => entry.url.endsWith("/workspaces/app/clone"))[1];
    assert.deepEqual(JSON.parse(bare.payload), { as: "solo" });
  } finally {
    await daemon.close();
  }
});

test("reads the network summary and log", async () => {
  const seen = [];
  const daemon = await mockDaemon((request, response) => {
    seen.push(`${request.method} ${request.url}`);
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "test" });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/sandboxes/demo/workspaces/app/network/summary") {
      envelope({ res: response }, 200, { allowed: 3, denied: 1 });
      return;
    }
    if (
      request.method === "GET" &&
      request.url === "/v1/sandboxes/demo/workspaces/app/network/log?verdict=deny&since_seq=7&limit=25"
    ) {
      envelope({ res: response }, 200, { entries: [{ seq: 7, verdict: "deny" }], next_seq: 8 });
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("demo").workspace("app");
    assert.equal((await ws.networkSummary()).denied, 1);
    const log = await ws.networkLog({ verdict: "deny", sinceSeq: 7, limit: 25 });
    assert.equal(log.entries[0].verdict, "deny");
    assert.ok(seen.includes("GET /v1/sandboxes/demo/workspaces/app/network/summary"));
  } finally {
    await daemon.close();
  }
});

test("exercises the network workspace and global surface", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    seen.push({
      method: request.method,
      url: request.url,
      payload: (await body({ req: request })).toString("utf8"),
    });
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "test" });
      return;
    }
    const ws = "/v1/sandboxes/demo/workspaces/app";
    if (request.method === "POST" && request.url === `${ws}/network/validate`) {
      envelope({ res: response }, 200, { valid: true });
      return;
    }
    if (request.method === "POST" && request.url === `${ws}/network/explain`) {
      envelope({ res: response }, 200, { decision: { verdict: "allow" } });
      return;
    }
    if (request.method === "POST" && request.url === `${ws}/network/rules`) {
      envelope({ res: response }, 200, { generation: 2 });
      return;
    }
    if (request.method === "POST" && request.url === `${ws}/network/mode`) {
      envelope({ res: response }, 200, { mode: "monitor" });
      return;
    }
    if (request.method === "PUT" && request.url === `${ws}/network/profile/install`) {
      envelope({ res: response }, 200, { profile: "install" });
      return;
    }
    if (request.method === "POST" && request.url === `${ws}/network/profile/install/use`) {
      envelope({ res: response }, 200, { profile: "install", generation: 3 });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/report") {
      envelope({ res: response }, 200, { total: 5 });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/presets") {
      envelope({ res: response }, 200, { presets: [{ name: "none" }] });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/block") {
      envelope({ res: response }, 200, { target: "evil.test", workspaces: 0 });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/feeds") {
      envelope({ res: response }, 200, { feeds: [] });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/feeds") {
      envelope({ res: response }, 200, { list: "ads" });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/ca") {
      envelope({ res: response }, 200, { project: "default", created: true });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/ca/rotate") {
      envelope({ res: response }, 200, { rotated: true });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/ca/status?project=default") {
      envelope({ res: response }, 200, { provisioned: true });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/ca/attach") {
      envelope({ res: response }, 200, { project: "default" });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/ca/detach") {
      envelope({ res: response }, 200, { detached: true });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/projects/default/ceiling") {
      envelope({ res: response }, 200, { deny_default_allow: false });
      return;
    }
    if (request.method === "PUT" && request.url === "/v1/projects/default/ceiling") {
      envelope({ res: response }, 200, { deny_default_allow: true });
      return;
    }
    if (
      request.method === "GET" &&
      request.url === "/v1/network/layers/project?project=default"
    ) {
      envelope({ res: response }, 200, { generation: 1 });
      return;
    }
    if (
      request.method === "PUT" &&
      request.url === "/v1/network/layers/project?project=default"
    ) {
      envelope({ res: response }, 200, { generation: 2 });
      return;
    }
    if (
      request.method === "DELETE" &&
      request.url === "/v1/network/layers/project?project=default"
    ) {
      envelope({ res: response }, 200, { cleared: true });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/lists/ads/diff?from=1&to=2") {
      envelope({ res: response }, 200, { added: ["b.test"], removed: [] });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/lists/ads/rollback") {
      envelope({ res: response }, 200, { version: "1" });
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("demo").workspace("app");
    const bundle = exampleBundle();
    assert.equal(bundle.layers.workspace.default, "deny");
    assert.equal((await ws.validateNetwork(bundle)).valid, true);
    assert.ok(seen.some((entry) => entry.url.endsWith("/network/validate")));
    assert.equal((await ws.explainNetwork({ target: "example.com" })).decision.verdict, "allow");
    await ws.addNetworkRule(allowRule(["example.com"]));
    assert.ok(seen.some((entry) => entry.url.endsWith("/network/rules")));
    await ws.setNetworkMode("monitor");
    assert.ok(seen.some((entry) => entry.url.endsWith("/network/mode")));
    await ws.saveNetworkProfile("install");
    assert.ok(seen.some((entry) => entry.url.endsWith("/network/profile/install")));
    await ws.saveNetworkProfile("install", bundle);
    const saved = seen.filter((entry) => entry.url.endsWith("/network/profile/install"))[1];
    assert.ok(JSON.parse(saved.payload).policy);
    assert.equal((await ws.useNetworkProfile("install")).generation, 3);
    assert.equal((await enc.network.report()).total, 5);
    assert.equal((await enc.network.presets()).presets[0].name, "none");
    const blocked = await enc.network.block("evil.test", { reason: "incident-1" });
    assert.equal(blocked.target, "evil.test");
    const blockCall = seen.find((entry) => entry.url === "/v1/network/block");
    assert.equal(JSON.parse(blockCall.payload).reason, "incident-1");
    assert.deepEqual(await enc.network.feeds(), { feeds: [] });
    await enc.network.feedSet("ads", { url: "https://x/y", channel: "s" });
    assert.equal((await enc.network.caInit()).created, true);
    assert.equal((await enc.network.caRotate()).rotated, true);
    assert.equal((await enc.network.caStatus()).provisioned, true);
    assert.equal((await enc.network.caAttach("demo", "app")).project, "default");
    assert.equal((await enc.network.caDetach("demo", "app")).detached, true);
    assert.equal("deny_default_allow" in (await enc.network.ceilingGet()), true);
    await enc.network.ceilingSet("default", { allow_domains: ["**.example.com"] });
    const ceiling = seen.find(
      (entry) => entry.method === "PUT" && entry.url === "/v1/projects/default/ceiling",
    );
    assert.deepEqual(JSON.parse(ceiling.payload), { allow_domains: ["**.example.com"] });
    assert.equal((await enc.network.projectLayerShow()).generation, 1);
    await enc.network.projectLayerSet("default", { rules: [] });
    assert.equal((await enc.network.projectLayerClear()).cleared, true);
    assert.deepEqual((await enc.network.listDiff("ads", "1", "2")).added, ["b.test"]);
    assert.equal((await enc.network.listRollback("ads", "1")).version, "1");
    const built = workspaceBundle([allowRule(["a.test"], { ports: [443] })], { mode: "monitor" });
    assert.equal(built.mode, "monitor");
    assert.deepEqual(built.layers.workspace.rules[0].ports, [443]);
  } finally {
    await daemon.close();
  }
});

test("downloads a snapshot archive through the framed upgrade", async () => {
  const daemon = await mockDaemon(
    (request, response) => {
      if (request.url === "/v1/daemon") {
        envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
        return;
      }
      failure({ res: response }, 404, {
        code: "PATH_NOT_FOUND",
        message: "no",
        retryable: false,
      });
    },
    (request, socket) => {
      assert.equal(
        request.url,
        "/v1/sandboxes/demo/workspaces/app/snapshots/snap-1/archive?offset=64",
      );
      socket.write(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: enclave-stream/1\r\n" +
          "Connection: Upgrade\r\nEnclave-Operation-Id: op-stream\r\n\r\n",
      );
      socket.write(
        frame(
          0x0a,
          Buffer.from(JSON.stringify({ stream: "snapshot-archive", snapshot: "snap-1" })),
        ),
      );
      socket.write(frame(0x01, Buffer.from("archive-bytes")));
      socket.write(frame(0x04, Buffer.from(JSON.stringify({ exit_code: 0 }))));
      socket.end();
    },
  );
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const stream = await enc
      .sandbox("demo")
      .workspace("app")
      .snapshots.downloadArchive("snap-1", { offset: 64 });
    let chunkBody = "";
    let exited = false;
    for await (const message of stream) {
      if (message.type === "stdout") chunkBody += Buffer.from(message.data).toString();
      if (message.type === "exit") exited = true;
    }
    assert.equal(chunkBody, "archive-bytes");
    assert.equal(exited, true);
  } finally {
    await daemon.close();
  }
});

test("uploads snapshot chunks as raw bytes", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push({
      method: request.method,
      url: request.url,
      contentType: request.headers["content-type"],
      payload,
    });
    envelope({ res: response }, 200, { received: payload.length });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const result = await enc
      .sandbox("demo")
      .workspace("app")
      .snapshots.uploadChunk({
        session: "sess-1",
        offset: 0,
        finalChunk: true,
        data: Buffer.from("chunk-bytes"),
        name: "snap-1",
        replace: true,
      });
    assert.equal(result.received, 11);
    const call = seen[1];
    assert.equal(call.method, "POST");
    assert.equal(
      call.url,
      "/v1/sandboxes/demo/workspaces/app/snapshots/import-stream?session=sess-1&offset=0&final=true&replace=true&name=snap-1",
    );
    assert.equal(call.contentType, "application/octet-stream");
    assert.equal(call.payload.toString(), "chunk-bytes");
  } finally {
    await daemon.close();
  }
});

test("deletes wait for leases only when asked", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    seen.push({ url: request.url, body: (await body({ req: request })).toString("utf8") });
    envelope({ res: response }, 200, { changed: true });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    await enc.sandbox("demo").delete();
    await enc.sandbox("demo").workspace("app").delete({ waitForLeasesMs: 500 });
    const bare = seen.find((call) => call.url === "/v1/sandboxes/demo");
    const waiting = seen.find((call) => call.url === "/v1/sandboxes/demo/workspaces/app");
    assert.equal(bare.body, "");
    assert.deepEqual(JSON.parse(waiting.body), { wait_for_leases_ms: 500 });
  } finally {
    await daemon.close();
  }
});

test("sandbox ensure sends plugin bootstrap fields", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    seen.push({ url: request.url, body: (await body({ req: request })).toString("utf8") });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    envelope({ res: response }, 200, {
      sandbox: { id: "oci-1", name: "ocibox", status: "running" },
      changed: true,
      changes: [],
    });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    await enc
      .sandbox("ocibox")
      .ensure({ bootstrapMethod: "plugin:bootstrap-oci", image: "alpine:3.19", suite: "oci" });
    const call = seen.find((entry) => entry.url === "/v1/sandboxes/ocibox");
    assert.deepEqual(JSON.parse(call.body), {
      start: true,
      suite: "oci",
      bootstrap_method: "plugin:bootstrap-oci",
      image: "alpine:3.19",
    });
  } finally {
    await daemon.close();
  }
});

test("manages network lists, profiles, layers, ca and stats", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push({ method: request.method, url: request.url, payload: payload.toString() });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/lists") {
      envelope({ res: response }, 200, { lists: [{ name: "team" }] });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/lists") {
      envelope({ res: response }, 200, { name: "team", version: "1" });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/lists/team") {
      envelope({ res: response }, 200, { name: "team", versions: 1 });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/lists/team/entries") {
      envelope({ res: response }, 200, { name: "team", version: "2", added: 1, removed: 0 });
      return;
    }
    if (request.method === "GET" && request.url.split("?")[0] === "/v1/network/ca") {
      envelope({ res: response }, 200, { certificate_pem: "PEM", sha256: "ab".repeat(32) });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/network/stats") {
      envelope({ res: response }, 200, { running: true, stats: { queries: 9 } });
      return;
    }
    if (request.method === "PUT" && request.url === "/v1/network/layers/system") {
      envelope({ res: response }, 200, { generation: 1, layer: {} });
      return;
    }
    if (request.method === "DELETE" && request.url === "/v1/network/layers/system") {
      envelope({ res: response }, 200, { cleared: true });
      return;
    }
    if (request.method === "POST" && request.url === "/v1/network/validate") {
      envelope({ res: response }, 200, { valid: true });
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: "no", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    assert.equal((await enc.network.listCatalog()).lists[0].name, "team");
    const created = await enc.network.listCreate({ name: "team", text: "a.test\n" });
    assert.equal(created.version, "1");
    assert.equal((await enc.network.listShow("team")).versions, 1);
    const patched = await enc.network.listEntries("team", { add: ["b.test"] });
    assert.equal(patched.added, 1);
    assert.equal((await enc.network.caShow()).sha256.length, 64);
    assert.equal((await enc.network.stats()).stats.queries, 9);
    assert.equal((await enc.network.systemLayerSet({ rules: [] })).generation, 1);
    assert.equal((await enc.network.systemLayerClear()).cleared, true);
    assert.equal((await enc.network.validate({ mode: "enforce" })).valid, true);
    assert.ok(seen.some((entry) => entry.url === "/v1/network/lists" && entry.payload.includes("\"team\"")));
    assert.ok(seen.some((entry) => entry.url === "/v1/network/lists/team/entries" && entry.payload.includes("b.test")));
  } finally {
    await daemon.close();
  }
});

test("reads project usage and history", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    seen.push({ method: request.method, url: request.url });
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/projects/acme/usage") {
      envelope({ res: response }, 200, { project: "acme", running_workspaces: 2 });
      return;
    }
    if (
      request.method === "GET" &&
      request.url.startsWith("/v1/projects/acme/usage/history")
    ) {
      envelope({ res: response }, 200, [
        { start: "2026-12-07T10:00:00Z", samples: 2, workspaces_avg: 1.5 },
      ]);
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: request.url });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const usage = await enc.projects.usage("acme");
    assert.equal(usage.running_workspaces, 2);
    const history = await enc.projects.usageHistory("acme", {
      from: "2026-12-07T00:00:00Z",
      granularity: "hour",
    });
    assert.equal(history.length, 1);
    assert.equal(history[0].samples, 2);
    const query = seen.find((entry) => entry.url.startsWith("/v1/projects/acme/usage/history"));
    assert.ok(query.url.includes("granularity=hour"));
    assert.ok(query.url.includes("from=2026-12-07T00%3A00%3A00Z"));
  } finally {
    await daemon.close();
  }
});

test("reads connection files for zero-config connect", async () => {
  const { parseConnectionFile, readConnectionFile } = await import("../dist/esm/connection-file.js");
  const parsed = parseConnectionFile(`
# a comment
[connection]
socket = "/tmp/custom/manager.sock" # trailing comment
mode = "system"

[project]
name = "acme"

[defaults]
sandbox = "demo"
ignored = 42
`);
  assert.equal(parsed.socket, "/tmp/custom/manager.sock");
  assert.equal(parsed.mode, "system");
  assert.equal(parsed.project, "acme");
  assert.throws(() =>
    parseConnectionFile('[project]\nname = "a"\nid = "b"\n'),
  );
  // Nearest file wins walking up.
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-conn-"));
  try {
    await fs.writeFile(path.join(directory, "enclave.toml"), '[project]\nname = "outer"\n');
    const nested = path.join(directory, "a", "b");
    await fs.mkdir(nested, { recursive: true });
    await fs.writeFile(
      path.join(directory, "a", "enclave.toml"),
      '[connection]\nsocket = "/tmp/inner.sock"\n',
    );
    const found = readConnectionFile(nested);
    assert.equal(found.socket, "/tmp/inner.sock");
    assert.equal(found.project, undefined);
    assert.equal(readConnectionFile(path.join(os.tmpdir())), undefined);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("connect uses the connection file socket", async () => {
  const daemon = await mockDaemon(async (request, response) => {
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: request.url });
  });
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-conn-"));
  const previous = process.cwd();
  try {
    await fs.writeFile(
      path.join(directory, "enclave.toml"),
      `[connection]\nsocket = "${daemon.socketPath}"\n\n[project]\nname = "acme"\n`,
    );
    process.chdir(directory);
    const enc = await Enclave.connect();
    assert.equal(enc.transport.socketPath, daemon.socketPath);
    assert.equal(enc.transport.project, "acme");
  } finally {
    process.chdir(previous);
    await daemon.close();
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("lists sandbox services", async () => {
  const daemon = await mockDaemon(async (request, response) => {
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.method === "GET" && request.url === "/v1/sandboxes/demo/services") {
      envelope({ res: response }, 200, [
        {
          workspace_id: "w-1",
          workspace_name: "db",
          service_name: "db.demo.enclave",
          status: "running",
          bridge_ip: "10.200.0.61",
          published_ports: [],
        },
      ]);
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: request.url });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const services = await enc.sandbox("demo").services();
    assert.equal(services.length, 1);
    assert.equal(services[0].service_name, "db.demo.enclave");
    assert.equal(services[0].bridge_ip, "10.200.0.61");
  } finally {
    await daemon.close();
  }
});

test("manages sandbox mesh links", async () => {
  let links = [];
  const daemon = await mockDaemon(async (request, response) => {
    if (request.method === "GET" && request.url === "/v1/daemon") {
      envelope({ res: response }, 200, { daemon_version: "2.5.0", capabilities: {} });
      return;
    }
    if (request.url.startsWith("/v1/sandboxes/demo/mesh/links")) {
      if (request.method === "POST") {
        links = [{ from_workspace: "a", to_workspace: "b", port: 5432, protocol: "tcp" }];
      }
      if (request.method === "DELETE") links = [];
      envelope({ res: response }, 200, links);
      return;
    }
    failure({ res: response }, 404, { code: "PATH_NOT_FOUND", message: request.url });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const box = enc.sandbox("demo");
    assert.deepEqual(await box.meshLinks(), []);
    const added = await box.meshAdd("a", "b", 5432);
    assert.equal(added.length, 1);
    assert.equal(added[0].to_workspace, "b");
    assert.deepEqual(await box.meshRemove("a", "b", 5432), []);
  } finally {
    await daemon.close();
  }
});

test("daemon lifecycle: capabilities, drain, stop, log-level, doctor", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push(`${request.method} ${request.url} ${payload.toString()}`);
    if (request.url === "/v1/daemon") {
      envelope({ res: response }, 200, {
        daemon_version: "9.9.9",
        protocol: { min: 1, max: 1 },
        capabilities: { streaming: true, leases: true },
        host: { kernel: "test", distro_agnostic: true },
        uptime_secs: 3,
        stop_budget_ms: 1000,
      });
      return;
    }
    envelope({ res: response }, 200, { ok: true });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const caps = await enc.capabilities();
    assert.equal(caps.streaming, true);
    assert.equal(caps.leases, true);
    await enc.drainDaemon({ timeoutMs: 5000, cancel: true });
    await enc.setLogLevel("debug");
    await enc.doctor({ repair: true });
    await enc.startupReport();
    await enc.stopDaemon();
    assert.ok(seen.some((line) => line.startsWith("POST /v1/daemon/drain")));
    assert.ok(seen.some((line) => line.includes('"timeout_ms":5000')));
    assert.ok(seen.some((line) => line.startsWith("POST /v1/daemon/log-level")));
    assert.ok(seen.some((line) => line.includes('"filter":"debug"')));
    assert.ok(seen.some((line) => line.startsWith("POST /v1/doctor")));
    assert.ok(seen.some((line) => line.includes('"repair":true')));
    assert.ok(seen.some((line) => line.startsWith("GET /v1/daemon/startup-report")));
    assert.ok(seen.some((line) => line.startsWith("POST /v1/daemon/stop")));
  } finally {
    await daemon.close();
  }
});

test("file mutations: stat, mkdir, remove, rename, copy, checksum, range", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push(`${request.method} ${request.url}`);
    if (request.url.includes("/files/stat")) {
      envelope({ res: response }, 200, { name: "x.txt", path: "/x.txt", kind: "file", size: 3 });
      return;
    }
    if (request.url.includes("offset=")) {
      // ranged read: raw bytes, not an envelope
      response.writeHead(200, { "Content-Type": "application/octet-stream" });
      response.end(Buffer.from("ell"));
      return;
    }
    envelope({ res: response }, 200, { ok: true });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("sb").workspace("app");
    await ws.files.stat("/x.txt");
    await ws.files.mkdir("/sub/dir", { parents: true });
    await ws.files.remove("/x.txt");
    await ws.files.remove("/sub", { recursive: true });
    await ws.files.rename("/a.txt", "/b.txt", { overwrite: true });
    await ws.files.copy("/b.txt", "/c.txt");
    await ws.files.checksum("/c.txt");
    const range = await ws.files.readRange("/hello.txt", 1, 3);
    assert.equal(range.toString(), "ell");
    await ws.pause();
    await ws.resume();
    assert.ok(seen.some((l) => l.startsWith("GET /v1/sandboxes/sb/workspaces/app/files/stat")));
    assert.ok(seen.some((l) => l.startsWith("POST /v1/sandboxes/sb/workspaces/app/files/mkdir")));
    assert.ok(seen.some((l) => l.startsWith("DELETE /v1/sandboxes/sb/workspaces/app/files")));
    assert.ok(seen.some((l) => l.startsWith("POST /v1/sandboxes/sb/workspaces/app/files/rename")));
    assert.ok(seen.some((l) => l.startsWith("POST /v1/sandboxes/sb/workspaces/app/files/copy")));
    assert.ok(seen.some((l) => l.startsWith("GET /v1/sandboxes/sb/workspaces/app/files/checksum")));
    assert.ok(seen.some((l) => l.startsWith("POST /v1/sandboxes/sb/workspaces/app/pause")));
    assert.ok(seen.some((l) => l.startsWith("POST /v1/sandboxes/sb/workspaces/app/resume")));
  } finally {
    await daemon.close();
  }
});

test("framed upload streams frames and resolves the summary", async () => {
  const { createServer } = await import("node:net");
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(`${tmpdir()}/enclave-upload-test-`);
  const socketPath = `${dir}/s.sock`;
  const received = [];
  const sockets = new Set();
  let meta = null;
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = Buffer.alloc(0);
    let upgraded = false;
    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!upgraded) {
        const headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd === -1) return;
        const head = buffer.subarray(0, headerEnd).toString();
        buffer = buffer.subarray(headerEnd + 4);
        if (head.startsWith("GET /v1/daemon")) {
          // Answer connect()'s info handshake with a success envelope.
          const body = Buffer.from(
            JSON.stringify({
              schema_version: 1,
              ok: true,
              data: {
                daemon_version: "0.0.0-test",
                protocol: { min: 1, max: 1 },
                capabilities: { streaming: true },
                host: { kernel: "test" },
                uptime_secs: 0,
                stop_budget_ms: 1000,
              },
            }),
          );
          socket.write(
            `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n`,
          );
          socket.write(body);
          return;
        }
        assert.match(head, /POST \/v1\/sandboxes\/sb\/workspaces\/app\/files\/stream/);
        upgraded = true;
        socket.write(
          "HTTP/1.1 101 Switching Protocols\r\nUpgrade: enclave-stream/1\r\nConnection: Upgrade\r\n\r\n",
        );
      }
      for (;;) {
        if (buffer.length < 5) return;
        const type = buffer.readUInt8(0);
        const length = buffer.readUInt32BE(1);
        if (buffer.length < 5 + length) return;
        const payload = buffer.subarray(5, 5 + length);
        buffer = buffer.subarray(5 + length);
        if (type === 0x0a) meta = JSON.parse(payload.toString());
        if (type === 0x03) received.push(payload.toString());
        if (type === 0x04) {
          const reply = Buffer.from(JSON.stringify({ path: meta.path, bytes_written: 5, sha256: "abc" }));
          const header = Buffer.alloc(5);
          header.writeUInt8(0x0a, 0);
          header.writeUInt32BE(reply.length, 1);
          socket.write(Buffer.concat([header, reply]));
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(socketPath, resolve));
  try {
    const enc = await Enclave.connect({ socketPath });
    const result = await enc.sandbox("sb").workspace("app").files.writeStream(
      "/hello.txt",
      Buffer.from("hello"),
    );
    assert.equal(result.bytes_written, 5);
    assert.equal(result.sha256, "abc");
    assert.deepEqual(meta, { path: "/hello.txt", overwrite: true, size: 5 });
    assert.equal(received.join(""), "hello");
  } finally {
    // Destroy live sockets (incl. the pooled keep-alive handshake
    // connection): server.close() alone lets them hold the event loop.
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("typed status/stats/health/doctor returns pass through daemon shapes", async () => {
  const routes = [];
  const daemon = await mockDaemon(async (req, res) => {
    routes.push(`${req.method} ${req.url}`);
    const reply = (data) => envelope({ res }, 200, data);
    if (req.url === "/v1/daemon/health" || req.url === "/v1/daemon/startup-report" || req.url === "/v1/doctor") {
      // handled by specific routes below
    } else if (req.url.startsWith("/v1/daemon")) {
      return reply({ daemon_version: "0.0.0-test", protocol: { min: 1, max: 1 }, capabilities: {}, host: {}, uptime_secs: 0, stop_budget_ms: 1 });
    }
    if (req.url === "/v1/sandboxes/sb/workspaces/app/status") {
      return reply({ id: "app-1", name: "app", status: "running", process_count: 3, created_at: "2026-01-01T00:00:00Z", allocated_path: "/x" });
    }
    if (req.url === "/v1/sandboxes/sb/workspaces/app/stats") {
      return reply({ id: "app-1", sandbox_id: "sb-1", name: "app", status: "running", pid: 42, cpu: { usage_usec: 1, percent: null, limit_percent: null, throttled_usec: null }, memory: {}, disk: {}, pids: { process_count: 3, task_count: null, limit: null }, io: {}, network: {}, lifecycle: { state: "running", keep_running: false } });
    }
    if (req.url === "/v1/stats") {
      return reply({ at: "2026-01-01T00:00:00Z", count: 1, running: 1, paused: 0, pids: {}, cpu: {}, memory: {}, disk: {}, network: {}, io: {}, items: [], missing: [] });
    }
    if (req.url === "/v1/daemon/health") {
      return reply({ state: "ready", checks: [], queues: {}, active_operations: [], last_progress_at: null, wedge_detector: { threshold_ms: 1, oldest_operation_age_ms: null, stalled: false, progress_wedge: false }, state_dir: "/s", socket_path: "/s.sock" });
    }
    if (req.url === "/v1/doctor") {
      await body({ req });
      return reply({ status: "ok", checks: [{ name: "cgroup_v2", status: "ok", detail: "" }] });
    }
    if (req.url === "/v1/daemon/startup-report") {
      return reply({ previous_exit_clean: true, journals_closed: 2 });
    }
    return failure({ res }, 404, { code: "PATH_NOT_FOUND", message: "nope", retryable: false });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const ws = enc.sandbox("sb").workspace("app");
    assert.equal((await ws.status()).process_count, 3);
    assert.equal((await ws.stats()).cpu.usage_usec, 1);
    assert.equal((await enc.stats()).count, 1);
    assert.equal((await enc.health()).state, "ready");
    const report = await enc.doctor();
    assert.equal(report.checks[0].name, "cgroup_v2");
    assert.equal((await enc.startupReport()).journals_closed, 2);
  } finally {
    await daemon.close();
  }
});

test("sandbox execSetup posts command and setup-cache fields", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (req, res) => {
    if (req.url.startsWith("/v1/daemon") && req.url === "/v1/daemon") {
      return envelope({ res }, 200, { daemon_version: "0.0.0-test", protocol: { min: 1, max: 1 }, capabilities: {}, host: {}, uptime_secs: 0, stop_budget_ms: 1 });
    }
    const parsed = JSON.parse((await body({ req })).toString() || "{}");
    seen.push({ method: req.method, url: req.url, body: parsed });
    return envelope({ res }, 200, { exit_code: 0, stdout: "ok\n", stderr: "", cached: false, reason: "ran" });
  });
  try {
    const enc = await Enclave.connect({ socketPath: daemon.socketPath });
    const sandbox = enc.sandbox("sb");
    const single = await sandbox.execSetup("apt-get update", { cacheSetup: true, setupCommands: ["apt-get update", "apt-get install -y jq"], setupIndex: 0 });
    assert.equal(single.exit_code, 0);
    assert.equal(single.cached, false);
    const results = await sandbox.execSetupCommands(["echo a", "echo b"], { cacheSetup: true });
    assert.equal(results.length, 2);
    const posts = seen.filter((s) => s.url.includes("/exec-setup"));
    assert.equal(posts.length, 3);
    assert.equal(posts[0].body.command, "apt-get update");
    assert.equal(posts[0].body.cache_setup, true);
    assert.deepEqual(posts[1].body.setup_commands, ["echo a", "echo b"]);
    assert.equal(posts[2].body.setup_index, 1);
  } finally {
    await daemon.close();
  }
});

test("files readArchive downloads and uploadArchive posts archive meta", async () => {
  const { createServer } = await import("node:net");
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-archive-"));
  const socketPath = path.join(dir, "s.sock");
  const sockets = new Set();
  let uploadMeta = null;
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let buffer = Buffer.alloc(0);
    let upgraded = false;
    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!upgraded) {
        const end = buffer.indexOf("\r\n\r\n");
        if (end === -1) return;
        const head = buffer.subarray(0, end).toString();
        buffer = buffer.subarray(end + 4);
        if (head.startsWith("GET /v1/daemon")) {
          const payload = Buffer.from(JSON.stringify({ schema_version: 1, ok: true, data: { daemon_version: "0.0.0-test", protocol: { min: 1, max: 1 }, capabilities: {}, host: {}, uptime_secs: 0, stop_budget_ms: 1 } }));
          socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${payload.length}\r\n\r\n`);
          socket.write(payload);
          return;
        }
        if (head.includes("archive=tar.gz")) {
          const payload = Buffer.from("TARBYTES");
          socket.write(`HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: ${payload.length}\r\n\r\n`);
          socket.write(payload);
          return;
        }
        upgraded = true;
        socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: enclave-stream/1\r\nConnection: Upgrade\r\n\r\n");
      }
      for (;;) {
        if (buffer.length < 5) return;
        const type = buffer.readUInt8(0);
        const length = buffer.readUInt32BE(1);
        if (buffer.length < 5 + length) return;
        const payload = buffer.subarray(5, 5 + length);
        buffer = buffer.subarray(5 + length);
        if (type === 0x0a) uploadMeta = JSON.parse(payload.toString());
        if (type === 0x04) {
          const reply = Buffer.from(JSON.stringify({ path: uploadMeta.path, bytes_written: 4, sha256: "x", extracted_entries: 3 }));
          const header = Buffer.alloc(5);
          header.writeUInt8(0x0a, 0);
          header.writeUInt32BE(reply.length, 1);
          socket.write(Buffer.concat([header, reply]));
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(socketPath, resolve));
  try {
    const enc = await Enclave.connect({ socketPath });
    const files = enc.sandbox("sb").workspace("app").files;
    assert.equal((await files.readArchive("/data", "tar.gz")).toString(), "TARBYTES");
    const summary = await files.uploadArchive("/data", Buffer.from("TARD"));
    assert.equal(summary.extracted_entries, 3);
    assert.equal(uploadMeta.archive, true);
    assert.equal(uploadMeta.path, "/data");
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("rootfs export/import/fetch roundtrip on a local state dir", async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-rootfs-"));
  const stateDir = path.join(root, "state");
  const otherState = path.join(root, "state2");
  try {
    for (const required of ["bin", "etc", "usr"]) {
      await fs.mkdir(path.join(stateDir, "sandboxes", "rootfs-cache", "bookworm", required), { recursive: true });
    }
    await fs.writeFile(path.join(stateDir, "sandboxes", "rootfs-cache", "bookworm", "etc", "marker"), "hello-rootfs");
    await fs.writeFile(path.join(stateDir, "sandboxes", "rootfs-cache", "index.json"), "{}");
    const enc = await Enclave.connect({ socketPath: path.join(root, "unused.sock") }).catch(() => null);
    assert.equal(enc, null);
    const { RootfsResource } = await import("../dist/esm/index.js");
    const rootfs = new RootfsResource(stateDir);
    const archive = path.join(root, "bookworm.tar.gz");
    const exported = await rootfs.export({ suite: "bookworm", output: archive });
    assert.equal(exported.cache, "bookworm");
    const other = new RootfsResource(otherState);
    const imported = await other.import({ archive, suite: "bookworm" });
    assert.equal(imported.action, "import");
    assert.equal(await fs.readFile(path.join(otherState, "sandboxes", "rootfs-cache", "bookworm", "etc", "marker"), "utf8"), "hello-rootfs");
    const fetched = await other.fetch({ url: `file://${archive}`, suite: "other", stateDir: otherState });
    assert.equal(fetched.action, "fetch");
    assert.equal(await fs.readFile(path.join(otherState, "sandboxes", "rootfs-cache", "other", "etc", "marker"), "utf8"), "hello-rootfs");
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
});
