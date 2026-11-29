# Plugins

The first plugin extension point is an out-of-process policy hook at workspace
start. A plugin is a directory with a `plugin.toml` manifest and an executable:

```toml
[plugin]
name = "deny-list"
version = "0.1.0"
kind = "policy"
command = "/etc/enclave/plugins.d/deny-list/check.sh"
args = []
timeout_secs = 5
enabled = true
```

Directories searched, in order of override by plugin name:

1. `<state-dir>/plugins/`
2. `/etc/enclave/plugins.d/`
3. `~/.config/enclave/plugins.d/`

The hook receives one JSON-RPC request on stdin:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "hook.pre_workspace_start",
  "params": {
    "operation_id": "op_01J9...",
    "project": "default",
    "sandbox": { "id": "demo-1234", "name": "demo" },
    "workspace": {
      "id": "app-5678",
      "name": "app",
      "limits": { "memory_bytes": 1073741824, "max_processes": 256 }
    }
  }
}
```

It answers with one line:

```json
{"result": {"decision": "allow"}}
```

or

```json
{"result": {"decision": "deny", "message": "internet access is not permitted"}}
```

The hook is fail-closed: a missing executable, timeout, non-zero exit, malformed
response, or unknown decision denies the start. The `message` is included in the
`POLICY_DENIED` error. `allow` does not receive a patch yet.

Inspect and validate plugins:

```bash
enclave plugin list
enclave plugin validate ./my-plugin
curl --unix-socket /run/enclave/manager.sock http://enclave/v1/plugins
```

There is no `plugin install` command yet; place the manifest and executable in a
plugin directory. Daemon plugins for auth, storage, logging, lifecycle hooks, and
plugin process supervision with declared permissions are future work.

## MCP adapter

`packages/mcp` exposes Enclave workspaces as MCP tools over stdio. It uses the
TypeScript SDK and supports `workspace_create`, `workspace_destroy`, `exec`,
`read_file`, `write_file`, and `list_files`. Configure an MCP client with the
`enclave-mcp` command and `ENCLAVE_SOCKET`.
