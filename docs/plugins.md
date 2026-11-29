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

[plugin.permissions]
network = false
max_memory_mb = 128
max_cpu_seconds = 30
max_processes = 32
max_open_files = 64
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

## Permissions and limits

`[plugin.permissions]` is optional; omitted fields use the defaults above. The
daemon enforces them in the plugin process before `exec`:

| Field | Default | Range | Enforcement |
|-------|---------|-------|-------------|
| `network` | `false` | bool | `false` creates an empty network namespace with no route to the host or internet. `true` inherits the daemon network. |
| `max_memory_mb` | `128` | 16–1024 | `RLIMIT_AS` |
| `max_cpu_seconds` | `30` | 1–300 | `RLIMIT_CPU` |
| `max_processes` | `32` | 1–256 | `RLIMIT_NPROC` |
| `max_open_files` | `64` | 16–4096 | `RLIMIT_NOFILE` |

Unknown permission fields and values outside the ranges make the manifest
invalid. Plugin discovery fails, and workspace starts fail closed before the
plugin is executed. The existing `timeout_secs` remains the wall-clock bound;
the plugin runs in its own process group and is terminated on timeout or
operation cancellation.

`plugin list` prints the declared network and limits; `GET /v1/plugins` returns
them in the `permissions` object.

Inspect and validate plugins:

```bash
enclave plugin list
enclave plugin validate ./my-plugin
curl --unix-socket /run/enclave/manager.sock http://enclave/v1/plugins
```

There is no `plugin install` command yet; place the manifest and executable in a
plugin directory. Declared filesystem permissions, signing, long-lived daemon
plugins, and the auth/storage/sink/lifecycle hook families are future work.

## MCP adapter

`packages/mcp` exposes Enclave workspaces as MCP tools over stdio. It uses the
TypeScript SDK and supports `workspace_create`, `workspace_destroy`, `exec`,
`read_file`, `write_file`, and `list_files`. Configure an MCP client with the
`enclave-mcp` command and `ENCLAVE_SOCKET`.
