import assert from "node:assert/strict";
import test from "node:test";

import { McpServer, TOOLS } from "../dist/index.js";

test("publishes the workspace tools", () => {
  const names = TOOLS.map((tool) => tool.name);
  for (const name of [
    "workspace_create",
    "exec",
    "read_file",
    "write_file",
    "list_files",
    "snapshot",
    "restore",
    "logs",
    "stats",
  ]) {
    assert.ok(names.includes(name), `missing ${name}`);
  }
});

test("answers initialization without a daemon", async () => {
  const server = new McpServer();
  const response = await server.handle({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {},
  });
  assert.equal(response.result.protocolVersion, "2024-11-05");
  assert.equal(response.result.serverInfo.name, "enclave");
});
