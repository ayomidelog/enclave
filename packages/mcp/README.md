# @enclave/mcp

MCP stdio server exposing Enclave workspaces as tools.

```json
{
  "mcpServers": {
    "enclave": {
      "command": "npx",
      "args": ["@enclave/mcp"],
      "env": { "ENCLAVE_SOCKET": "/run/enclave/manager.sock" }
    }
  }
}
```

Tools: `workspace_create`, `workspace_destroy`, `exec`, `read_file`, `write_file`, `list_files`, `snapshot`, `restore`, `logs`, and `stats`. Every tool takes a `sandbox` and `workspace`; file paths are confined to `/home`. `resources/list` and `resources/read` expose workspace logs and stats through `enclave://<sandbox>/<workspace>/logs` and `.../stats` URIs. The server uses `@enclave/sdk`, so the daemon must be running and the socket must be reachable by the process.

The server speaks newline-delimited JSON-RPC 2.0 on stdin/stdout. It implements the MCP `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, and `resources/read` methods (plus the `notifications/initialized` no-op) and returns typed Enclave error codes in the error data.
