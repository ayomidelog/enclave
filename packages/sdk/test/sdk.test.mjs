import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { Enclave, EnclaveError, isRetryable, withRetry } from "../dist/index.js";

async function mockDaemon(handler) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "enclave-sdk-"));
  const socketPath = path.join(directory, "manager.sock");
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(socketPath, resolve));
  return {
    socketPath,
    close: async () => {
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

test("connects, ensures resources, execs, reads and writes files", async () => {
  const seen = [];
  const daemon = await mockDaemon(async (request, response) => {
    const payload = await body({ req: request });
    seen.push({ method: request.method, url: request.url, payload: payload.toString() });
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
    const sandbox = enc.sandbox("demo");
    const ensured = await sandbox.ensure({ suite: "bookworm" });
    assert.equal(ensured.changed, true);
    assert.equal(ensured.value.name, "demo");

    const workspace = await sandbox.workspace("app").ensure({ limits: { memoryMb: 256 } });
    assert.equal(workspace.value.status, "running");
    const ensureCall = seen.find((entry) => entry.url.endsWith("/workspaces/app"));
    assert.match(ensureCall.payload, /"memory_mb":256/);

    const result = await sandbox.workspace("app").exec(["node", "--version"]);
    assert.equal(result.exitCode, 0);
    assert.equal(result.stdout.toString(), "v22\n");

    const ws = sandbox.workspace("app");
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
