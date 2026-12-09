# Configuration

Enclave supports an optional TOML configuration file for setting defaults that apply to all commands.

## File Location

The configuration file is loaded from the first path that exists:

1. Explicit path via `--config` flag: `enclave --config /path/to/config.toml ...`
2. `$XDG_CONFIG_HOME/enclave/config.toml` when `XDG_CONFIG_HOME` is set (no fallback to `$HOME/.config` when it is set but the file is absent)
3. `$HOME/.config/enclave/config.toml` otherwise

If no configuration file is found, Enclave uses built-in defaults.

## Project connection file

A project may add `enclave.toml` at or above the current directory. It is found by walking parent directories and applies to commands that connect to a daemon:

```toml
[connection]
socket = "/run/user/1000/enclave/manager.sock"

[project]
name = "alpha"
```

`connection.mode` is `system` (the default), `user`, an SSH destination URL that makes every command in the project connect through a tunnel, or `ephemeral`/`remote` (both refused here with guidance: they are daemon/launch modes, not connection modes). Other fields: `connection.autostart`, `connection.runtime`, `connection.ssh_socket`, `project.id`, and `[defaults]` (`sandbox`, `template`):

```toml
[connection]
mode = "ssh://deploy@build-01:2222/run/enclave/manager.sock"
ssh_identity = "~/.ssh/build-01"
ssh_options = ["ConnectTimeout=10"]
```

The URL is `ssh://[user@]host[:port][/remote/socket]`; the remote socket defaults to the standard daemon path, and `ssh_socket` overrides the embedded path when set. An explicit `--socket` or `--tls-address` wins over the mode, and commands that never dial the daemon ignore it.

Precedence is explicit command-line flags, then `ENCLAVE_SOCKET`, then the nearest `enclave.toml` (with `connection.mode = "user"` outranking the user config's socket), then the user configuration file, then built-in defaults. `enclave config show --effective` prints the resolved config paths, socket, project, and automatic start setting. The SDKs resolve the same way from their `connect()` options: explicit socket, then `ENCLAVE_SOCKET`, then the nearest `enclave.toml` socket and project, then the default. An SSH-tunnel mode is refused there with guidance, since only the CLI dials tunnels implicitly.

## Example

```toml
# Override defaults when running as root — for example, to store state on a data volume
socket = "/run/enclave/manager.sock"
state_dir = "/opt/enclave/state"
pid_file = "/run/enclave/manager.pid"
debootstrap_binary = "debootstrap"
workspace_apparmor_profile = "enclave-workspace"
workspace_selinux_label = "system_u:system_r:container_t:s0"
socket_group = "enclave"
suite = "bookworm"
mirror = "http://deb.debian.org/debian"
bootstrap_method = "debootstrap"
wait_secs = 5

# Workspace lifecycle policy
idle_stop_after_secs = 900
destroy_after_secs = 86400
max_running_workspaces = 8
default_workspace_cpu_percent = 50
default_workspace_max_processes = 512
sweep_interval_secs = 30
sweep_enabled = true
evict_idle = true
task_count_threshold = 1024
detached_process_threshold = 32

# Opt-in Prometheus endpoint on GET /v1/metrics
metrics_enabled = false

# Audit chain rotation: rotate past this size, keep this many segments
audit_max_bytes = 67108864
audit_retain_files = 10
```

## Options

Since Enclave requires root privileges, the defaults below are the values used when running as root (UID 0). Non-root paths follow the XDG Base Directory convention.

| Key | Default (root) | Description |
|-----|----------------|-------------|
| `socket` | `/run/enclave/manager.sock` | Path to the daemon Unix socket. Non-root: `$XDG_RUNTIME_DIR/enclave/manager.sock`, or `/run/user/<uid>/enclave/manager.sock` when `XDG_RUNTIME_DIR` is unset. |
| `state_dir` | `/root/.local/state/enclave` | Directory where Enclave stores all sandbox and workspace data. Non-root: `$XDG_STATE_HOME/enclave` or `$HOME/.local/state/enclave`. |
| `pid_file` | `/run/enclave/manager.pid` | Path to the daemon PID file. Non-root: `$XDG_RUNTIME_DIR/enclave/manager.pid`, or `/run/user/<uid>/enclave/manager.pid` when unset. |
| `debootstrap_binary` | `debootstrap` | Name or path of the `debootstrap` binary. Required only when creating a sandbox with the `debootstrap` bootstrap method. |
| `workspace_apparmor_profile` | unset | Optional AppArmor profile name applied to workspace runtime helpers via `setpriv`. The profile must already exist on the host. |
| `workspace_selinux_label` | unset | Optional SELinux label applied to workspace runtime helpers via `setpriv`. The label must already exist and be valid on the host. |
| `socket_group` | unset | Group allowed to connect to the daemon socket. The socket becomes `root:<group>` mode `0660`; callers still need policy grants for non-exempt actions. |
| `suite` | `bookworm` | Default Debian suite for sandbox creation. |
| `mirror` | `http://deb.debian.org/debian` | Default Debian mirror URL. |
| `bootstrap_method` | `debootstrap` | Default bootstrap method for sandbox creation (`debootstrap` or `cached_rootfs`). |
| `wait_secs` | `5` | Seconds to wait for the daemon to start during `daemon start`. |
| `idle_stop_after_secs` | unset | Default idle window. A running workspace with no active command, live port connection, or real request during this window is stopped. `0` disables idle stops. |
| `destroy_after_secs` | unset | Default retention after a workspace stops. A stopped workspace older than this is destroyed unless it is pinned with `keep_running`; its files are kept when unset or `0`. |
| `default_workspace_cpu_percent` | unset | CPU share inherited by a workspace that does not declare `cpu_percent`. |
| `default_workspace_max_processes` | unset | Process cap inherited by a workspace that does not declare `max_procs`. |
| `max_running_workspaces` | unset | Daemon-wide cap on running workspace runtimes. A sandbox may set its own cap. |
| `sweep_interval_secs` | `30` | How often the daemon evaluates idle and retention policy. |
| `sweep_enabled` | `true` | Whether the daemon runs the lifecycle sweep. |
| `evict_idle` | `true` | Whether the sweep stops idle workspaces. When false, `doctor` still reports them. |
| `task_count_threshold` | `1024` | Workspace task count at which `doctor` warns. Tasks include threads. |
| `detached_process_threshold` | `32` | Number of tracked detached processes at which `doctor` warns. |
| `metrics_enabled` | `false` | Serve the opt-in Prometheus endpoint on `GET /v1/metrics`. See [Metrics](metrics.md). |
| `audit_max_bytes` | `67108864` | Rotate the audit chain once the active file passes this many bytes. |
| `audit_retain_files` | `10` | Rotated audit segments kept per chain; older ones are deleted. |
| `snapshot_high_water_percent` | `90` | State-disk usage percent past which the sweeper keeps one snapshot per workspace; `0` disables the guard. |
| `allow_host_local` | `false` | Let workspaces reach host-local addresses and the metadata endpoint; otherwise the bridge keeps the protections installed regardless of workspace policy. |

## Logging

`ENCLAVE_LOG` sets the filter (default `info`). `--log-format json|text|auto` selects the format for one invocation, but `ENCLAVE_LOG_FORMAT` is checked first, so the environment wins over the flag for a process. When neither is set, a daemon whose stderr is not a terminal uses JSON and an interactive CLI uses compact text. (The shipped systemd unit sets no log-format variable.)

## Runtime

`ENCLAVE_RUNTIME_PREFIX` sets the default prefix for `enclave runtime`. `ENCLAVE_SOCKET` is honored by the SDKs when no socket path is supplied.

## Workspace Lifecycle Policy

The lifecycle settings are defaults, not immediate commands. `idle_stop_after_secs` controls when the daemon may stop a running workspace; `destroy_after_secs` controls when a stopped workspace's files may be deleted. They are separate so a workspace can release its runtime and mounts long before its files are eligible for removal.

Activity is recorded only by real operations: `start`, `enter`, `exec`, `cp`, and traffic through a published port. `status` and `stats` do not extend a workspace's idle window. A workspace is not stopped while it has an active command lease, a foreground job, a live published-port connection, or an explicit `keep_running` pin. An ordinary background job does not pin the workspace unless it was started with `keep_running` or the Enclavefile sets `run_keep_running`.

Both windows can be overridden per workspace in the Enclavefile with `idle_stop_after_secs` and `destroy_after_secs`, or changed at runtime with `workspace keep`. A value of zero disables that action. The sweep runs every `sweep_interval_secs`; set `sweep_enabled = false` to disable it, or `evict_idle = false` to keep the doctor checks without stopping idle workspaces.

`default_workspace_cpu_percent` and `default_workspace_max_processes` are copied into a workspace record when it is created if the workspace omits those limits. They are resource limits, not lifecycle policy: changing the configuration does not rewrite an existing workspace's declared limits.

The daemon-wide `max_running_workspaces` is independent of a sandbox's own cap. Capacity is reserved under the registry lock when a start commits. A request that would exceed either cap fails with a structured conflict; it does not stop another workspace implicitly. Use `workspace keep --keep-running` for a workspace that must survive idle stop and destroy-after retention deletion.

## CLI Flag Overrides

Some options can also be set via CLI flags, which take precedence over the config file:

```bash
enclave --config /path/to/config.toml daemon start
enclave daemon start --state-dir /custom/state
enclave daemon start --pid-file /custom/pid
enclave daemon start --debootstrap-binary /usr/sbin/debootstrap
enclave daemon start --workspace-apparmor-profile enclave-workspace
enclave daemon start --workspace-selinux-label 'system_u:system_r:container_t:s0'
enclave daemon start --wait-secs 10
enclave daemon start --idle-stop-after-secs 900 --destroy-after-secs 86400
enclave daemon start --max-running-workspaces 8
enclave daemon start --default-workspace-cpu-percent 50
enclave daemon start --default-workspace-max-processes 512
enclave daemon start --metrics-enabled
enclave create mybox --bootstrap-method cached_rootfs
enclave create mybox --max-running-workspaces 4
enclave workspace keep mybox agent1 --idle-stop-after-secs 1800
```

## State Directory Layout

See [Storage](storage.md) for the full state layout.
