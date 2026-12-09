# enclave-sdk (Python)

Python client for the Enclave v1 control API.

```python
from enclave_sdk import Enclave, SpawnedEnclave

enc = Enclave.connect("/run/enclave/manager.sock")

# Or connect with zero configuration: with no socket path, connect() uses
# ENCLAVE_SOCKET, then the nearest enclave.toml ([connection] socket and
# [project] name, walking up from the working directory), then the default.
auto = Enclave.connect()

# Or start an ephemeral daemon that is stopped and removed on close:
with SpawnedEnclave.spawn() as spawned:
    tmp = spawned.enclave
```

## Runtime installer

`python -m enclave.runtime` downloads, verifies, and manages side-by-side binaries in the same prefix layout the CLI uses:

```bash
python -m enclave.runtime install --version 3.0.0-pre
python -m enclave.runtime install --channel stable
python -m enclave.runtime list
python -m enclave.runtime use 3.0.0-pre
python -m enclave.runtime remove 3.0.0-pre
python -m enclave.runtime verify
python -m enclave.runtime path
python -m enclave.runtime doctor
```

GitHub downloads verify against the pinned release key before extraction.
```python
sandbox = enc.sandbox("devbox")
sandbox.ensure(suite="bookworm")  # EnsureResult: .value, .changed, .changes
workspace = sandbox.workspace("app")
workspace.ensure(memory_mb=1024)

result = workspace.exec(["python", "--version"])
print(result.stdout.decode(), result.exit_code)

workspace.files.write("/home/notes.md", b"hello")
print(workspace.files.list("/home"))

workspace.create_snapshot("before-change")
workspace.restore_snapshot("before-change")

processes = workspace.processes(tree=True)
workspace.kill_all(1000)
workspace.cancel_job("job-id")

lease = enc.leases.acquire(target={"sandbox": "devbox"}, ttl_ms=60_000)
enc.leases.release(lease.lease_id)

template = enc.templates.build("devbox", "app", "node")
enc.templates.instantiate(template["name"], template["version"], "devbox", "app-copy")

services = enc.sandbox("devbox").services()
history = enc.projects.usage_history("acme", granularity="day")
enc.sandbox("devbox").mesh_add("api", "db", 5432)

for event in enc.events(sandbox="devbox"):
    print(event.type, event.data)

stream = workspace.exec_stream(["sh", "-c", "echo start; sleep 2; echo done"])
for chunk in stream:
    print(chunk.stream, chunk.data)
print(stream.result.exit_code)
```

`exec_stream` streams output while the command runs, accepts `stream.write_stdin(...)` and `stream.close_stdin()`, and supports `stream.cancel()`. Pass `pty=True` for an interactive shell or a command that needs a terminal; `stream.resize(cols, rows)` updates its window. `stream_file(path, follow=True)`, `stream_logs(follow=True)`, and `stream_stats(interval_ms=1000)` return framed streams with `meta`, `stdout`, `event`, and `exit` messages; data windows are replenished automatically as messages are consumed. Use `exec` for a buffered, scrubbed result.

Requires Python 3.10+ and a running Enclave daemon. The client uses only the standard library and has no runtime dependencies.

## Setup commands and rootfs cache

`sandbox.exec_setup(command, cache_setup=True, setup_commands=[...], setup_index=0)`
runs one setup command in the sandbox rootfs daemon-side (the same path
Enclavefile `setup` uses); `exec_setup_commands([...])` runs a list in order.
With `cache_setup`, results are recorded under a daemon-computed key.

`enclave.rootfs()` is host-local cache maintenance mirroring `enclave rootfs`:
`fetch(url, suite=...)`, `import_archive(archive, suite=...)`, and
`export(output, suite=...)` over `<state-dir>/sandboxes/rootfs-cache`.
Import drops the cache index; the daemon rebuilds its fingerprints on next
ensure.

## Remote daemons

Pass `remote` to reach a daemon over TLS 1.3 instead of the Unix socket, with a client certificate, a bearer token, or both:

```python
from enclave_sdk import Enclave, RemoteOptions

with open("server-ca.pem", "rb") as handle:
    ca = handle.read()

enc = Enclave.connect(
    remote=RemoteOptions(address="build-01:7443", ca=ca, token="enk_...")
)
```

Without a TLS listener, forward the remote socket over SSH. Establish one tunnel and share it; the context manager closes it:

```python
from enclave_sdk import Enclave, SshOptions, SshTunnel

with SshTunnel.establish(
    SshOptions(destination="deploy@build-01", remote_socket="/run/enclave/manager.sock")
) as tunnel:
    enc = Enclave.connect(socket_path=tunnel.path)
```

## Network policy

Build a workspace policy from rule helpers and push it live; `enc.network` covers lists, learn, profiles, CA, layers, validate/explain, and log/summary/report:

```python
from enclave_sdk import allow_rule, deny_rule, workspace_bundle

bundle = workspace_bundle([allow_rule(["github.com"]), deny_rule(["*.tracker.example"])])
workspace.set_network(bundle)
print(workspace.network())
print(enc.network.summary(workspace="app"))
```

## Troubleshooting

Every failure is an `EnclaveError` with a stable `code`. Look the code up in [docs/errors.md](../../docs/errors.md) for its cause and fix, and pass the `operation_id` to `enclave trace` for the phases, logs, and audit entries behind it.
