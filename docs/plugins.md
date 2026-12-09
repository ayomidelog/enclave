# Plugins

A plugin is an out-of-process executable described by `plugin.toml`. Enclave supports admission policy hooks, lifecycle hooks, auth providers, snapshot/template storage, and audit/event sinks. Plugins can run once per call or stay resident, may request filesystem reads and writes, and can be signed and restricted to trusted artifacts.

## Manifest

```toml
[plugin]
name = "deny-list"
version = "0.1.0"
kind = "policy"
mode = "oneshot"          # oneshot or long_lived
on_failure = "fail_closed" # fail_closed or fail_open
command = "/etc/enclave/plugins.d/deny-list/check.sh"
args = []
timeout_secs = 5
enabled = true

[plugin.permissions]
network = false
filesystem_read = ["/etc/enclave/policy-data"]
filesystem_write = []
max_memory_mb = 128
max_cpu_seconds = 30
max_processes = 32
max_open_files = 64
```

Directories searched, with `/etc` overriding a state-local plugin of the same name:

1. `<state-dir>/plugins/`
2. `/etc/enclave/plugins.d/`

The command can be relative to the plugin directory or absolute inside the artifact; an absolute command outside the artifact must be a system runtime path under `/usr`, `/bin`, `/sbin`, `/lib`, or `/lib64`. Relative commands are what make an artifact installable in a different state directory; use a relative command for an artifact that `plugin install` will copy. `timeout_secs` accepts 1–300 seconds.

## Hook protocol

A one-shot plugin receives one JSON-RPC request on stdin and writes one JSON response. Stdin is closed after the request is written, and the daemon waits for the process to exit before it reads the response, so answer and exit promptly; a process that waits for a second request is killed at the manifest timeout:

```json
{"jsonrpc":"2.0","id":1,"method":"hook.pre_workspace_start",
 "params":{"operation_id":"op_01J9...","project":"default",
           "sandbox":{"id":"demo-1234","name":"demo"},
           "workspace":{"id":"app-5678","name":"app","limits":{}}}}
```

```json
{"result":{"decision":"allow"}}
```

A denial returns `{"result":{"decision":"deny","message":"reason"}}` and becomes `POLICY_DENIED`. An unknown decision, timeout, crash, malformed JSON, or unavailable executable is a plugin failure. `fail_closed` turns that into `PLUGIN_UNAVAILABLE`; `fail_open` logs the failure and continues. Cancellation always stops the hook.

An `allow` decision may carry a `patch` with JSON Patch operations that mutate the start's limits, like a mutating admission webhook:

```json
{"result":{"decision":"allow","patch":[
  {"op":"replace","path":"/limits/memory_bytes","value":536870912}]}}
```

Only `add` and `replace` onto `/limits/cpu_seconds`, `/limits/cpu_percent`, `/limits/max_processes`, `/limits/max_open_files`, and `/limits/memory_bytes` are accepted, with correctly typed values. `disk_bytes` is rejected: growing storage needs an image resize, not a metadata edit. Anything else is a plugin failure handled under `on_failure`. Applied patches persist to the workspace metadata, so later limit syncs enforce the values the start applied, and the audit record for the start carries them as `policy_patches`.

A `long_lived` plugin keeps one process for repeated calls. After spawn the daemon sends:

```json
{"jsonrpc":"2.0","id":1,"method":"plugin.hello","params":{"protocol":1}}
```

The plugin must answer `{"id":1,"result":{"protocol":1}}` and then answer every hook request on its stdin. Stdout carries JSON-RPC lines only; stderr is logged. Every call has the manifest timeout. If the process exits or times out, the call fails per `on_failure`, the process is killed, and the next attempt waits with exponential backoff from 200 ms to 5 s. A successful call resets the backoff. All calls to one plugin are serialized.

## Permissions

`network = false` runs the plugin in an empty network namespace. A long-lived plugin has no cumulative CPU rlimit because it is not a single hook call; its per-call timeout is the bound.

Filesystem access is enforced with Landlock ABI 3 or newer (Linux 6.2+). Each plugin can read and execute:

- its own artifact directory and system runtime paths under `/usr`, `/bin`, `/sbin`, `/lib`, and `/lib64`;
- a small set of runtime files such as `/etc/ld.so.cache`, `/etc/passwd`, and `/dev/null`.

It can read and write its private data directory at `<state-dir>/plugin-data/<name>/`. `filesystem_read` adds read and execute paths; `filesystem_write` adds read, write, create, and remove paths. Paths must be absolute, normalized, not `/`, and must exist when the plugin starts. Symlinks inside the artifact are rejected so the signed tree and the loaded tree are the same.

Every plugin also runs under a seccomp deny filter (the same host-escape list as workspace commands), with no capabilities and `no_new_privs`. Each plugin gets its own cgroup carrying hard `memory.max`/`pids.max` limits for the whole process tree plus a `cpu_shares` weight, so a busy plugin takes a configured share of contended cores. Set `run_as_uid` (and optionally `run_as_gid`, defaulting to the UID) to run the plugin as another user: the data directory is chowned to it and the artifact tree is made readable. Neither may be `0`; changing the UID of an existing data tree needs a reinstall.

Other limits are applied before `exec`:

| Field | Default | Range | Enforcement |
|-------|---------|-------|-------------|
| `max_memory_mb` | `128` | 16–1024 | `RLIMIT_AS` plus cgroup `memory.max` |
| `max_cpu_seconds` | `30` | 1–300 | `RLIMIT_CPU` for one-shot plugins |
| `max_processes` | `32` | 1–256 | `RLIMIT_NPROC` plus cgroup `pids.max` |
| `max_open_files` | `64` | 16–4096 | `RLIMIT_NOFILE` |
| `run_as_uid` / `run_as_gid` | daemon's (GID defaults to the UID when `run_as_uid` is set; `run_as_gid` without `run_as_uid` is rejected) | non-zero UID | `setuid`/`setgid` before `exec` |
| `seccomp` | `true` | boolean | seccomp host-escape deny filter |
| `cpu_shares` | `100` | 1–10000 | cgroup `cpu.weight` |

`RLIMIT_NPROC` counts processes for the real UID, so a low value can block helpers on a busy host. The daemon process group is killed on timeout, cancellation, shutdown, or daemon death.

## Auth provider plugins

An `auth` plugin supplies credentials for one or more built-in providers. It must stay resident and negotiate the versioned handshake:

```toml
[plugin]
name = "vault-github"
kind = "auth"
mode = "long_lived"
providers = ["github"]
command = "./vault-github"
timeout_secs = 5

[plugin.permissions]
secrets_read = ["github"]
network = true
```

The daemon sends `plugin.hello` with `{"protocol":1,"kind":"auth","providers": ["github"]}` and requires `{"result":{"protocol":1}}`. Credential retrieval uses `auth.token` with `{"provider":"github","owner":null}`; the response is `{"result":{"token":"...","expires_in_secs":60}}`. `expires_in_secs` defaults to 60 and is capped at 3600. Tokens are cached per plugin, provider, and owner; an expired entry is fetched again and the new value is injected atomically on the next command or stream refresh.

The daemon checks both `providers` and `permissions.secrets_read` before any call. A provider missing from either list is skipped, logged, and falls back to the stored auth token; a plugin whose manifest lacks `secrets_read` for a provider it declares is additionally refused at the RPC boundary and the denial is written to the auth audit log with the plugin's name. Installing a manifest is the permission grant: review `plugin permissions` output before installing, because the daemon enforces exactly what is declared there.

Beyond the built-in `enclave`, `github`, and `npm` providers, a plugin may declare custom providers with an explicit variable mapping:

```toml
providers = ["vault-token"]
[plugin.provider_env]
vault-token = "VAULT_TOKEN"
```

Custom names are lowercase with digits, dashes, and underscores; variables are `UPPER_SNAKE` and must not shadow a built-in provider. Resolution exports the mapped variable. An auth plugin must declare at least one provider and must grant `secrets_read` for each one.

Auth plugin tokens follow the same path as stored provider tokens: they are written into the workspace's provider directory, exported by the wrapper, and scrubbed from buffered exec output and exec/file/log streams. Streams re-resolve at most once per second and retain rotated values in their scrubber. A plugin failure is logged and falls back to anything stored for that provider; it does not add a new credential to the workspace.

## Storage backend plugins

A `storage` plugin is a resident snapshot/template backend:

```toml
[plugin]
name = "store-remote"
kind = "storage"
mode = "long_lived"
stores = ["snapshots", "templates"]
command = "./store-remote"
timeout_secs = 30

[plugin.permissions]
network = true
```

The handshake includes the declared stores. The daemon calls:

- `storage.put` with `{store,key,path}` after a snapshot or template has been built in a staging directory under the plugin data directory. `path` exists and contains the complete tree; replace the stored object atomically.
- `storage.get` with the same shape when a local object is missing. `path` does not exist and the plugin must create it with the stored tree.
- `storage.delete` with `{store,key}` before a snapshot is garbage-collected or a template is removed. Treat a missing key as success.

Paths are always under `<state-dir>/plugin-data/<plugin>/storage/`. The daemon canonicalizes the path before and after the call and rejects symlinks or special files returned by the plugin, so it never accepts an arbitrary host path. Keys are `sandbox/workspace/snapshot` for snapshots and `project/template/version` for templates.

The local snapshot/template tree remains a cache: list operations read it, and a missing object is fetched before restore, clone, instantiate, verify, diff, or export. Fetched data is installed through a same-filesystem staging directory and an atomic rename; snapshots are digest-verified before they are accepted. Creating a snapshot/template or importing a snapshot fails and restores the local tree if the remote put fails. Template removal and snapshot GC delete the remote copy first, so a failed delete leaves the local copy intact. Internal snapshots created for a template build or clone are not mirrored.

Only the first enabled storage plugin that declares the requested store is used. A plugin failure fails the operation rather than silently treating the object as stored.

## Bootstrap plugins

A `bootstrap` plugin builds a sandbox rootfs from an image reference instead of debootstrap. A sandbox created with `bootstrap_method: "plugin:<name>"` passes its `image` field through:

```toml
[plugin]
name = "bootstrap-oci"
kind = "bootstrap"
mode = "oneshot"
command = "/usr/bin/python3"
args = ["oci.py"]
timeout_secs = 300

[plugin.permissions]
network = true
```

The daemon calls `bootstrap.build` with `{image, path}`. `path` is a staging directory under `<state-dir>/plugin-data/<plugin>/bootstrap/` that does not exist yet; the plugin creates it and fills it with the rootfs tree. After the call the daemon re-resolves the path, rewrites absolute symlinks to equivalent root-relative ones (real images use them, and they would escape the tree under host-side path joins), then rejects trees with more than a million entries, sockets, or symlinks that still resolve outside the tree, and installs the result at the sandbox rootfs. An empty tree or a plugin error fails sandbox creation before the sandbox is recorded. `examples/plugins/bootstrap-oci` pulls a registry image with the standard library and boots it; the pull honors `ENCLAVE_OCI_REGISTRY` as a registry mirror override.

## Lifecycle plugins

A `lifecycle` plugin observes or gates workspace operations:

```toml
[plugin]
name = "audit-hooks"
kind = "lifecycle"
mode = "oneshot" # or long_lived
hooks = [
  "pre_start", "post_start", "pre_stop", "post_stop",
  "pre_snapshot", "post_snapshot", "pre_restore", "post_restore",
  "pre_clone", "post_clone", "pre_destroy", "post_destroy",
]
command = "./audit-hooks"
timeout_secs = 5
```

Each call uses the method `hook.<name>` with `{operation_id, project, hook, sandbox:{id,name}, workspace:{id,name}}`. Snapshot and restore calls add `snapshot`; clone calls add `target` or `targets`; post-destroy adds `mode`.

A pre hook must return `{"result":{"decision":"allow"|"deny","message":"..."}}`.
A denial becomes `POLICY_DENIED` and aborts before the operation changes host state. A missing decision or a failed call follows `on_failure`: `fail_closed` aborts with `PLUGIN_UNAVAILABLE`, while `fail_open` logs and continues. Post hooks run after a successful operation; their failures are logged and never fail the completed operation. Hooks are discovered per call, so enabling or disabling a plugin takes effect on the next hook.

Hooks fire for workspace-scoped API operations, including workspace creation. Sandbox-wide start/stop, template instantiation, and automatic sweeper actions currently bypass them.

## Configuration schemas

A plugin may declare a JSON Schema for its configuration:

```toml
[plugin]
name = "configured"
kind = "policy"
command = "./configured"
config_schema = "schema.json"
```

The schema file is relative to the plugin artifact and is verified as part of the signed tree. Configuration is stored under `<state-dir>/plugin-config/<name>.json` and validated before it is saved or passed to the plugin. `GET /v1/plugins/{name}/config` reads it and `PUT /v1/plugins/{name}/config` validates and stores it. The loaded value is delivered to a long-lived plugin in its `plugin.hello` params as `config`, and to one-shot plugins as a `config` field in each hook call. A plugin without a declared schema accepts any JSON value.

## Sink plugins

A `sink` plugin receives audit entries and event records out of process:

```toml
[plugin]
name = "sink-syslog"
kind = "sink"
mode = "long_lived"
sinks = ["audit", "events"]
command = "./sink-syslog"
timeout_secs = 10

[plugin.permissions]
network = true
```

The daemon calls `sink.audit` with `{"entry": {...}}` for every appended audit record and `sink.event` with `{"event": {...}}` for every published event. The payloads are the same JSON the API returns. Delivery uses a bounded queue of 1024 records and never blocks a request or event publisher; a full queue drops the record and logs at most one warning per minute. A failing sink is logged, counted in the plugin metrics, and retried by the usual supervisor backoff. Sinks are best-effort by design and cannot fail the operation that produced the record. Only enabled sink plugins that declare the matching sink receive that record. `examples/plugins/sink-file` is a minimal sink that appends both record kinds to a JSONL file.

## Signed artifacts

Put trusted Ed25519 public keys in `<state-dir>/plugin-keys/` or `/etc/enclave/plugin-keys.d/`. If either directory exists, every discovered plugin must have a valid `plugin.sig`; a missing or invalid signature fails plugin discovery and workspace starts as `PLUGIN_UNAVAILABLE`. An existing but empty key directory therefore rejects all signed-plugin loads.

A key file is either the raw 32-byte public key in base64 or an Ed25519 SubjectPublicKeyInfo PEM:

```bash
openssl genpkey -algorithm ED25519 -out plugin-key.pem
openssl pkey -in plugin-key.pem -pubout -out plugin-keys/deny-list.pub
```

The signature is the base64 Ed25519 signature over the SHA-256 artifact digest. The digest covers every regular file in the plugin directory, including paths, modes, and contents, and excludes `plugin.sig`. Print it with:

```bash
enclave plugin digest /etc/enclave/plugins.d/deny-list
```

Then sign and store the signature:

```bash
enclave plugin digest /etc/enclave/plugins.d/deny-list | xxd -r -p > digest.bin
openssl pkeyutl -sign -inkey plugin-key.pem -rawin -in digest.bin -out plugin.sig.bin
base64 -w0 plugin.sig.bin > /etc/enclave/plugins.d/deny-list/plugin.sig
```

Multiple keys are tried in turn. `enclave plugin key list` shows each key's fingerprint, source, and path; `enclave plugin key remove NAME` revokes a state-local key. System keys under `/etc/enclave/plugin-keys.d/` are managed by the host administrator and can be listed but not removed through the daemon. Removing the last key leaves the directory configured and therefore rejects every signed plugin until a new key is installed. Keep plugin directories and key directories root-owned and not writable by the plugin or its users: discovery verifies the artifact before execution, so a writable directory is a trust-boundary bypass.

## Commands

```bash
enclave plugin config NAME [FILE]
enclave plugin install ./my-plugin
enclave plugin install https://example.com/plugins/deny-list.tar.gz#sha256=<digest>
enclave plugin list
enclave plugin enable NAME
enclave plugin disable NAME
enclave plugin permissions NAME
enclave plugin logs NAME --tail 200
enclave plugin validate ./my-plugin
enclave plugin digest ./my-plugin
curl --unix-socket /run/enclave/manager.sock http://enclave/v1/plugins
```

`plugin install` accepts a local artifact directory, its `plugin.toml`, a `.tar`, `.tar.gz`, or `.tgz` archive, or an `https://` URL to one. It copies or downloads the artifact into a private staging directory under `<state-dir>/plugins/.staging/`, validates the manifest and signature against the daemon trust store, and renames it into `<state-dir>/plugins/<name>/`. Archives may contain `plugin.toml` at the root or in exactly one top-level directory; extraction rejects absolute paths, `..`, symlinks, special files, duplicate entries, and artifacts over the install limits. Reinstalling the same name swaps the artifact atomically and preserves its enable/disable state.

Remote URLs must use HTTPS. Plain HTTP is accepted only for loopback hosts. Append `#sha256=<64 hex characters>` to pin the archive digest; a mismatch aborts before extraction. Downloads follow redirects within the same scheme, cap the archive at 256 MiB, and time out after 300 seconds. Without a fragment the transport is the only integrity check, so pin the digest for production installs.

`plugin enable` and `plugin disable` write a state-local override in `<state-dir>/plugin-state/<name>`; the override applies to a plugin from any discovery root and survives reinstalling the artifact. `plugin list` reports the effective state, and `plugin permissions` shows the verified manifest, limits, and declared paths. `plugin logs` reads the bounded per-plugin stderr/lifecycle log at `<state-dir>/plugin-logs/<name>.log`; old logs rotate once at 1 MiB.

`plugin validate` checks the manifest and permissions but does not verify a signature, because it has no daemon trust store. `plugin list` returns the daemon-verified `signed` flag. Installation, enable/disable, logs, and permissions require the default project and a daemon connection.

## CLI commands

A plugin may contribute CLI commands that run as `enclave <name> [args...]`:

```toml
[[plugin.commands]]
name = "login"
description = "Authenticate the vault plugin"
run = "commands/login" # default when omitted
```

The executable must live inside the artifact (`commands/<name>` by default); it ships with `plugin install` and is covered by the artifact signature. Any subcommand the built-in parser does not recognize is offered to enabled plugins, first match in daemon list order. The command runs CLI-side as the caller with `ENCLAVE_SOCKET` and `ENCLAVE_PROJECT` set, stdio attached, and its exit status propagated exactly. Disabled plugins' commands are refused by name. `enclave plugin commands` lists what is available.

## MCP adapter

`packages/mcp` exposes workspaces as MCP tools over stdio: `workspace_create`, `workspace_destroy`, `exec`, `read_file`, `write_file`, `list_files`, `snapshot`, `restore`, `logs`, and `stats`. See `packages/mcp/README.md` for the client configuration. It is an SDK-level adapter, not a daemon plugin.
