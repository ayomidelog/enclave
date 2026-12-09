# Enclave

Run multiple isolated workspaces in one base system.

![Enclave demo: one rootfs, many isolated workspaces](docs/assets/demo.gif)

Enclave gives each workspace its own processes, mounts, network, and `/home` while they all share one prepared root filesystem, so parallel agents or services stop colliding without five copies of the same toolchain. It is built directly on Linux namespaces, OverlayFS, and cgroup v2.

**Isolation for your own workloads, not a VM boundary.** Enclave is a local development tool: it separates work from work, and it is not designed to contain hostile code or to replace a hypervisor. See [Limitations](docs/limitations.md) for what that means in practice.

## Why Enclave exists

I was running multiple AI agents in parallel and needed each one isolated: separate filesystem, separate processes, no cross-contamination.

The obvious answer was Docker. But every container needed its own copy of Node, Python, whatever the agent used. Five agents meant five redundant installs, five images to maintain, five containers with identical tooling just to keep them apart.

What I actually wanted was simple: one environment with everything installed, split into isolated workspaces. Global tools shared, everything else separated. That didn't exist. So I built it.

## How it differs from Docker

| | Enclave | Docker |
|---|---|---|
| **Rootfs sharing** | All workspaces share one sandbox rootfs | Each container has its own layered rootfs |
| **Idle lifecycle** | Tracks activity, command leases, jobs, and retention per workspace | Containers remain until explicitly removed |
| **Environment source** | `debootstrap` or prebuilt rootfs | OCI images pulled from registries |
| **Runtime** | Single daemon → direct `unshare`/`nsenter` | dockerd → containerd → runc |
| **Configuration** | Single `Enclavefile` (TOML) | `Dockerfile` + `docker-compose.yml` |
| **Distribution** | None — local only | Push/pull via registries |
| **Scope** | Local dev and workspace isolation | Production container orchestration |

Enclave is not a Docker replacement for shipping images, and it is not a VM or hypervisor. It is a Linux-only local development isolation tool built directly on namespaces, OverlayFS, and cgroup primitives.

**Linux only.** Enclave depends on Linux kernel features (`unshare`, user namespaces, idmapped mounts, OverlayFS, `/proc` namespaces), not on any specific distribution. macOS and Windows are not supported.

## Install

The **daemon** runs as root: it creates namespaces, mounts, cgroups, and firewall rules. Every command in the Quickstart below is shown with `sudo`. Installing places a system binary at `/usr/local/bin/enclave`.

Non-root clients can use the daemon over a group-accessible socket:

```bash
sudo enclave service setup-access --user alice
sudo enclave daemon start --socket-group enclave
sudo enclave policy allow --uid 1000 workspace.status
```

Local commands that manage tokens, rootfs caches, systemd units, or the daemon process still require root.

### Release binary (no build)

Prebuilt for x86_64 Linux, built on Ubuntu 22.04 so it runs against the older glibc of Ubuntu 22.04 and Debian 12:

```bash
curl -fL https://github.com/ayomidelog/enclave/releases/latest/download/enclave-linux-x86_64.tar.gz -o enclave-linux-x86_64.tar.gz
curl -fL https://github.com/ayomidelog/enclave/releases/latest/download/enclave-linux-x86_64.tar.gz.sha256 -o enclave-linux-x86_64.tar.gz.sha256
curl -fL https://github.com/ayomidelog/enclave/releases/latest/download/enclave-linux-x86_64.tar.gz.minisig -o enclave-linux-x86_64.tar.gz.minisig
sha256sum -c enclave-linux-x86_64.tar.gz.sha256
minisign -V -m enclave-linux-x86_64.tar.gz -P RWSbLseYFMT1htDAIURO6RAKBCfHpe5G5SpcrUzK/bB+qIBG2xkHvHKT
tar -xzf enclave-linux-x86_64.tar.gz
sudo install -m 0755 enclave-linux-x86_64 /usr/local/bin/enclave
enclave --version
```

### Debian and RPM packages

Releases also ship `enclave_<version>_amd64.deb` and `enclave-<version>.x86_64.rpm`. They install the binary to `/usr/bin/enclave`, the systemd service and socket units, and the `enclave` group for socket access, and enable the service:

```bash
sudo apt install ./enclave_2.4.2-1_amd64.deb      # Debian/Ubuntu
sudo dnf install ./enclave-2.4.2-1.x86_64.rpm     # Fedora/RHEL
```

### Container image

`ghcr.io/ayomidelog/enclave` carries the daemon plus its host tools. Workspaces need host namespaces, so run it privileged with a state volume:

```bash
docker run --privileged -v enclave-state:/var/lib/enclave \
  ghcr.io/ayomidelog/enclave:2.4.2
```

### From source

The host tools listed under [Requirements](#requirements) are needed to build and to run; on Debian or Ubuntu that is:

```bash
sudo apt-get install -y util-linux iproute2 iptables e2fsprogs
```

Then:

```bash
git clone https://github.com/ayomidelog/enclave.git
cd enclave
./scripts/install.sh
```

The installer builds the release binary with cargo and installs it to `/usr/local/bin`. The toolchain is pinned to Rust 1.85.0 in `rust-toolchain.toml`; [CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup, and [Requirements](#requirements) below covers the kernel side.

## Upgrading

From a checkout, `./scripts/update.sh` pulls, reinstalls, and restarts the daemon:

```bash
cd enclave
./scripts/update.sh
```

**Back up the state directory first if you are coming from 1.x.** 2.0.0 versions the registry, and a registry written by a newer Enclave is refused rather than guessed at, so going back to 1.x afterwards means restoring the state directory from that backup. Stopping the daemon first is enough to make the copy quiet: a workspace runtime outlives the daemon, so this does not interrupt anything running.

```bash
sudo enclave daemon stop
sudo cp -a /root/.local/state/enclave /root/.local/state/enclave.1.x.bak
```

2.0.0 also bounds every lifecycle wait, so a host slower than the defaults can fail a start that used to succeed. The failure names the variable that raises it; the whole table is in [Runtime details](docs/runtime-details.md). [CHANGELOG.md](CHANGELOG.md) lists the rest of what changed.

2.4.2 is a drop-in patch release for concurrent workspace commands. It does not change the registry schema, daemon protocol, or lifecycle policy. The optional `ENCLAVE_EXEC_PER_WORKSPACE` setting can cap concurrency per workspace; leaving it unset uses the daemon-wide exec pool as the only command capacity bound.

2.4.0 adds optional workspace activity and lifecycle fields. The registry schema is unchanged, and no idle-stop, retention, CPU, or process policy changes unless the daemon or workspace configures one, so upgrading does not alter lifecycle behavior by itself. A 2.4.0 registry still loads in 2.3.2, but the older binary ignores the new fields and drops them when it next writes the registry. Reapply idle, retention, and `keep_running` settings after a rollback.

**Rolling back from 2.1.0 loses `owner` bindings.** 2.1.0 adds an optional `owner` field to a workspace record, and 2.0.0 ignores a field it does not know rather than refusing the record — so a 2.1.0 registry loads in 2.0.0, but the next lifecycle operation rewrites it without `owner`. A workspace that had one then resolves against the shared namespace, which is the behaviour every workspace had before 2.1.0. If you might roll back, keep the token in the shared namespace as well, or re-set the bindings afterwards with `enclave up` from an Enclavefile that declares them.

## Control API

The daemon serves a versioned HTTP/1.1 JSON API on its Unix socket. It is the same surface the CLI uses, and every response is a typed envelope with a stable `operation_id`:

```bash
SOCK=/run/enclave/manager.sock
curl --unix-socket $SOCK http://enclave/v1/daemon
curl --unix-socket $SOCK -X PUT http://enclave/v1/sandboxes/devbox/workspaces/api \
  -H 'Enclave-Protocol: 1' -H 'Content-Type: application/json' \
  -d '{"limits":{"memory_mb":1024},"wait":{"condition":"running"}}'
curl --unix-socket $SOCK -X POST http://enclave/v1/sandboxes/devbox/workspaces/api/exec \
  -H 'Enclave-Protocol: 1' -H 'Content-Type: application/json' \
  -d '{"argv":["/bin/sh","-lc","node --version"]}'
```

`GET /v1/events` streams server-sent events, and `GET/PUT .../files?path=/home/...` plus `GET .../ls?path=/home` operate on workspace files. The generated OpenAPI document is [schemas/v1/openapi.json](schemas/v1/openapi.json), and the narrative reference is [docs/protocol/index.md](docs/protocol/index.md).

For automation, every CLI command accepts `--json` (alias `--porcelain`). It prints one envelope on stdout, sends progress and logs to stderr, and uses the protocol exit codes (`4` not found, `5` conflict, `6` permission, `7` timeout, `8` declined, `9` cleanup incomplete).

## Quickstart

**Every command here needs root.** Enclave starts its daemon on first use, so there is nothing to launch by hand.

**1. Scaffold an Enclavefile:**

```bash
sudo enclave init
```

**2. Edit it:**

```toml
[sandbox]
name = "devbox"
suite = "bookworm"

setup = [
  "apt install -y nodejs python3 cargo",
]

[workspace.api]
name = "api"
run = "node server.js"
workspace_dir = "./project"
ports = ["127.0.0.1:3001:3000/tcp"]

[workspace.shell]
name = "shell"
```

**3. Bring it up:**

```bash
sudo enclave up
```

**4. Enter a workspace:**

```bash
sudo enclave workspace enter devbox shell
```

**5. Reach a workspace service from the host when needed:**

```bash
curl http://127.0.0.1:3001
sudo enclave workspace port list devbox api
```

**6. Stream logs and inspect metrics:**

```bash
sudo enclave workspace logs api --follow
sudo enclave workspace stats api
sudo enclave stats
```

**7. Copy files to or from a running workspace when needed:**

```bash
sudo enclave workspace cp devbox shell ./notes.md ws:/home/notes.md
sudo enclave workspace cp devbox shell ws:/home/output.txt ./output.txt
```

Use the `ws:/` prefix on exactly one path to identify the workspace side. The command streams regular files and directories through the namespace boundary; see the [Command Reference](docs/commands.md) for copy semantics and current limitations.

**8. Tear it down:**

```bash
sudo enclave down
```

## Requirements

- Any modern Linux distribution with kernel 5.12+ recommended for idmapped mounts
- OverlayFS support (built-in on most kernels, or `modprobe overlay`)
- Namespace support (user, PID, mount, network, UTS)
- `util-linux` with `mount` support for `X-mount.idmap` and `setpriv`
- `iproute2`
- `iptables` (either `iptables-nft` or `iptables-legacy`; auto-detected at runtime)
- `debootstrap` only if using the `debootstrap` bootstrap method (default)
- Rust toolchain for building

Enclave relies exclusively on Linux kernel features. There is no distro detection or distro-specific branching at runtime. It runs on Debian, Ubuntu, Fedora, Arch, Alpine, and other distributions that provide the required kernel and util-linux features.

Workspace runtimes are hardened with user-namespace isolation, capability dropping, read-only `/proc/sys` and `/sys` remounts, seccomp deny rules, and optional AppArmor/SELinux hooks.

The daemon also tracks lifecycle activity. Real `start`, `enter`, `exec`, `cp`, and published-port operations update a durable timestamp; `status` and `stats` do not. Idle runtimes are stopped through the normal verified stop path, with their files kept until a separate `destroy_after` window expires. Foreground commands and live published-port connections prevent an idle stop, while background commands are durable jobs with an optional TTL and `keep_running` pin. Sandbox and daemon running-workspace caps reject a start at capacity instead of stopping another workspace, and only an explicit `keep_running` pin protects one from idle stop and destroy-after retention deletion.

Use `enclave workspace jobs <sandbox> <workspace>` to inspect tracked commands and `enclave ps --processes` for a per-process view with PID, PPID, PGID, age, CPU, RSS, thread count, and detached-job identity. `enclave workspace stats` reports `process_count` (PID-namespace processes) separately from `task_count` (cgroup threads/tasks). `enclave workspace cancel <sandbox> <workspace>` stops the current command through its verified helper process group.

Managed workspace disk limits cover more than `/home`: when `disk_mb` is configured, the workspace uses a quota-backed root OverlayFS layer, so writes under `/opt`, `/var`, `/etc`, `/root`, `/home`, and workspace-private `/tmp` consume that workspace's allocation. The shared sandbox rootfs remains the lower layer and is not modified by those writes.

Temporary files normally survive a workspace stop when they are stored on managed disk. To get reset-on-restart behavior, opt in per workspace:

```toml
[workspace.builder]
name = "builder"
clear_tmp_on_restart = true
```

## Bootstrap Methods

Enclave supports multiple methods for creating sandbox root filesystems:

| Method | Description | When to use |
|---|---|---|
| `debootstrap` (default) | Builds a Debian/Ubuntu rootfs locally | Standard usage on any distro with `debootstrap` installed |
| `cached_rootfs` | Copies a prebuilt minimal rootfs from the Enclave state dir | Distro-agnostic; use any rootfs (Alpine, Fedora, etc.) |

### Using `debootstrap` (default)

```bash
sudo apt-get install -y debootstrap util-linux iproute2   # Debian/Ubuntu
sudo pacman -S debootstrap util-linux iproute2             # Arch
sudo dnf install -y debootstrap util-linux iproute2        # Fedora
```

```bash
sudo enclave create mybox --suite bookworm
```

### Using a cached rootfs

Import a rootfs archive to register it in the cache index. Use `--suite` for a suite-specific cache or `--base` for a generic cache:

```bash
sudo enclave rootfs import --suite bookworm ./bookworm-rootfs.tar.gz
# or
sudo enclave rootfs import --base ./minimal-rootfs.tar.gz
```

Then create a sandbox with:

```bash
sudo enclave create mybox --bootstrap-method cached_rootfs
```

Or set it in your `Enclavefile`:

```toml
[sandbox]
name = "devbox"
bootstrap_method = "cached_rootfs"
```

### Sharing a prebuilt rootfs

If you want Docker-like first-run speed, build the rootfs once, package it, host the archive somewhere like GitHub Releases, then fetch it into Enclave's cache:

```bash
sudo enclave rootfs export --suite bookworm --output ./bookworm-rootfs.tar.gz
```

Publish `bookworm-rootfs.tar.gz`, then on another machine fetch it directly:

```bash
sudo enclave rootfs fetch --suite bookworm https://github.com/ayomidelog/enclave/releases/download/rootfs-bookworm-2026-06-07/bookworm-rootfs-clean-2026-06-07.tar.gz
```

You can also import a local archive without an extra `curl` step:

```bash
sudo enclave rootfs import --suite bookworm ./bookworm-rootfs.tar.gz
```

Current published example asset:

- Release page: `https://github.com/ayomidelog/enclave/releases/tag/rootfs-bookworm-2026-06-07`
- Asset: `bookworm-rootfs-clean-2026-06-07.tar.gz`

## Parallel AI agents example

A concrete Enclave setup is a small agent swarm that shares one prepared toolchain but keeps each role isolated:

```toml
[sandbox]
name = "agents"
setup = [
  "apt install -y git nodejs python3",
]

[workspace.planner]
name = "planner"
run = "./agent.sh planner"
workspace_dir = "./agents/planner"

[workspace.coder]
name = "coder"
run = "./agent.sh coder"
workspace_dir = "./agents/coder"

[workspace.reviewer]
name = "reviewer"
run = "./agent.sh reviewer"
workspace_dir = "./agents/reviewer"
```

That gives you one sandbox rootfs with shared system packages, while each agent gets its own `/home`, process tree, network namespace, logs, and lifecycle controls. When `workspace_dir` points at a host project directory, Enclave mounts it through an idmapped bind mount rather than a raw host bind.

If a workspace needs to serve a dev app back to the host browser, add `ports = ["127.0.0.1:3001:3000/tcp"]` in the `Enclavefile` or use `sudo enclave workspace port publish ...` after startup.

## Cloning a workspace

```bash
sudo enclave workspace clone devbox api --as api-copy
```

A clone takes a consistent snapshot of the source, creates a new workspace with the same limits and credentials policy, and seeds its files. Host-mounted project directories are not copied, and published ports are not inherited.

## Changing resources on a running environment

Limits are set at creation and changed afterwards with `resize`. Every target is optional, so raising one leaves the others alone:

```bash
# A workspace: memory is a cgroup value and does not interrupt the workspace;
# a disk change restarts it the way any image resize has to.
sudo enclave workspace resize devbox api --memory-mb 2048
sudo enclave workspace resize devbox api --disk-mb 8192

# A sandbox: memory and process limits apply to a running sandbox, and
# --disk-mb sets the budget its workspaces' allocations are measured against.
sudo enclave resize devbox --memory-mb 8192
sudo enclave resize devbox --disk-mb 32768
```

Both directions work, and `--no-memory-limit` / `--no-disk-budget` remove a limit instead of setting one. A disk allocation can be shrunk, and a shrink that the data does not fit in is refused before anything is written, naming the smallest allocation that would work. A sandbox's disk budget is a cap rather than a size: a sandbox rootfs is a shared lower layer, so what it allocates is the sum of its workspaces' images, and a workspace cannot be created or grown past the budget. Every reason a request could be refused is checked before a running workspace is stopped for it, so a refused resize leaves it running. A memory limit is enforced by the cgroup and by the session's address-space limit, and both are moved together, so a raise is usable without a restart. See the [Command Reference](docs/commands.md) for the full surface.

Running-workspace capacity is separate from a resource limit. Set it on the sandbox with `--max-running-workspaces`, change it with `enclave resize`, or set a daemon-wide cap in `config.toml`. At capacity, a start returns a conflict; Enclave does not stop another workspace to make room.

```bash
sudo enclave create devbox --max-running-workspaces 4
sudo enclave resize devbox --max-running-workspaces 6
sudo enclave workspace keep devbox api --keep-running
```

## Lifecycle tiers

Enclave has three ways to put a workspace away, and they preserve different things. Which one to use is a question about what the work inside the workspace holds that is expensive to rebuild, so each is stated in those terms.

| Command | Runtime and its PID | Memory and processes | Mounts | Files | Typical cost |
|---|---|---|---|---|---|
| `pause` / `resume` | kept | kept, and frozen while paused | kept | kept | ~0.2 s |
| `stop` / `start` | released and rebuilt | lost | released and rebuilt | kept | ~0.9 s warm |
| `destroy` | released | lost | released | removed | a stop, plus deletion |

A `pause` freezes the sandbox cgroup and leaves everything else where it is. The processes keep their PIDs, their memory, and their mounts, so a program that was running continues from where it was rather than starting over. That is the tier to reach for when the workspace holds something that took minutes to build and cannot be rebuilt cheaply, such as a loaded model, a warm cache, or a long test run in progress.

A `stop` releases the runtime and everything only the runtime held, and keeps the workspace files. A later `start` builds a new runtime from those files, so the processes are new processes with new PIDs and nothing in memory survives. Use it when the workspace is between jobs.

A `destroy` does what a `stop` does and then removes the workspace files and its record. Use it when the work inside the workspace is finished with.

The published number for each tier is measured by the benchmark under `tools/perf/` that exercises it: `live-lifecycle.sh` for stop and start, `live-pause.sh` for pause and resume, `live-quota.sh` for the storage tier whose workspace owns an ext4 image rather than a directory, `live-loaded.sh` for a sandbox whose workspaces are all busy at once, and `live-ports.sh` for the published-port lifecycle across all of them. They are separate runs because a change to one tier is not a change to another, and one number covering all of them would describe none of them. `live-ports.sh` is a correctness run rather than a measurement: the workspace layer never binds a listener, so the daemon has to be in the loop for the ports to exist at all.

## Auth Providers

Enclave supports minimal token-based auth providers for workspace access to service credentials.

```bash
sudo enclave auth login github
sudo enclave auth list
sudo enclave auth logout github
```

### Store a provider token

```bash
sudo enclave auth login github
# paste the token at the prompt
```

To provision one from a script, where there is no terminal to prompt at, read the value from standard input so it stays out of the shell history and the process list:

```bash
printf '%s' "$TOKEN" | sudo enclave auth store --user alice --provider github
```

Tokens are stored under the Enclave state directory, not in the workspace and not in your shell history.

### Scope a token to a user

A workspace with an `owner` reads that user's tokens, so two workspaces on one sandbox can hold different credentials for the same provider:

```toml
[workspace.api]
name = "api"
owner = "alice"
auth = ["github"]
```

A workspace with no `owner` reads the shared token it always did. An owner with nothing stored gets nothing rather than falling back to the shared token, so one user can never be handed another's credential.

### Declare workspace auth providers

```toml
[workspace.api]
name = "api"
auth = ["github", "npm"]
env_tokens = ["ENCLAVE_TOKEN"]
```

When `env_tokens` are declared and configured, Enclave injects matching read-only files under `/run/enclave/env/` and exports them as plain environment variables during `workspace enter`, `workspace exec`, and runtime command execution.

### Ask for a credential that is not a provider

An `env_token` is any well-formed variable name, not just the three providers', so a workspace can hold a credential Enclave has no provider for — a vault entry, a service login, a card field:

```toml
[workspace.vault]
name = "vault"
owner = "alice"
env_tokens = ["NETFLIX_PASSWORD", "GTBANK_CARD_NUMBER"]
```

The value comes from the store slot the name derives, which is the name lowercased with `_` written as `-`:

```bash
printf '%s' "$NETFLIX_PASSWORD" | \
  sudo enclave auth store --user alice --provider netflix-password
```

`NETFLIX_PASSWORD` is then exported for every command in that workspace, and the value is scrubbed out of captured output the same way a provider token is. A name that is one of the providers' variables — `GITHUB_TOKEN` — still reads that provider's token, so declaring one that way keeps working.

The variable has to be one the wrapper inside the workspace will export: uppercase letters, digits, and `_`. A name that could never be injected is refused when the workspace is defined rather than stored and silently never used.

Revoking is immediate. Enclave re-resolves the store and rewrites the workspace's credential files before every command, so `enclave auth logout` takes effect on the next `workspace exec` rather than the next restart.

### Security model

- Tokens are stored only in the Enclave state directory, either at `<state_dir>/auth/<provider>.token` for the shared namespace or at `<state_dir>/auth/users/<user_id>/<provider>.token` for one user's. The file name is a provider name or the slot an environment token derives, so the store holds one credential per name either way.
- Token files are validated for strict ownership and mode (`0600`, root-owned) before use.
- A token value is only ever read from standard input; no command takes one as an argument, and `auth list` prints providers and dates without values.
- `workspace exec` replaces every injected token value in the captured output with `[REDACTED]`, so a command that prints a credential does not put it in your terminal. `--no-scrub` turns that off for debugging; the workspace's own command log is redacted either way, because a token written there would outlive the command.
- Every store, revoke, and inject is recorded in `<state_dir>/auth/audit.log`, which names the action, the namespace, the provider, and the workspace and never the value.
- Enclave does **not** read host credential sources like `~/.ssh`, `~/.gitconfig`, or other host secret files.
- Tokens are only injected for credentials explicitly declared in workspace configuration, by provider (`auth`) or by variable name (`env_tokens`).

Missing provider tokens log warnings and do not block workspace startup.

## Security at a glance

Enclave uses kernel-enforced UID authentication on its Unix socket, a UID-based policy engine, per-workspace user/PID/mount/network/UTS namespaces, idmapped `/home` mounts, capability dropping, read-only `/proc/sys` and `/sys` remounts, masked kernel-info proc/sys paths, host-local and metadata network blocks, and a seccomp deny list for runtime hardening.

It is designed for local development isolation, not for hostile multi-tenant workloads or VM-grade isolation. For the full threat model, setup-command caveats, and current constraints, see [docs/security.md](docs/security.md) and [docs/limitations.md](docs/limitations.md).

## Runtime recovery

Enclave protects each configured state directory with an exclusive daemon lock. If a daemon or runtime is interrupted, run diagnostics before manually removing state:

```bash
sudo enclave doctor
sudo enclave doctor --repair
```

`doctor --repair` reconciles stale registry records, workspace namespace references, mounts, and safe orphaned files, and resolves an interrupted lifecycle transition rather than only reporting it: an interrupted stop is completed and an interrupted start is rolled back, unless the launch had already written the workspace's own record, in which case the next daemon completes the start because that record names the runtime and its start time. Destructive commands require a running daemon by default; use `sudo enclave daemon start` or opt in for one command with `--start-daemon`.

Every lifecycle operation runs under one operation id. Mutating commands print it, a failure names it, and the id identifies the operation's durable record under the state directory's `operations/` directory, its log lines, and its phase timings. When a command reports a failure, that id is how to find what it did.

## Snapshot Archives

Workspace snapshots are stored locally as copy-based directories, and Enclave can package and restore them as portable archives:

```bash
sudo enclave snapshot export mybox ws1 snap1 --output ./ws1-snap1.tar.gz
sudo enclave snapshot import mybox ws1 --name imported-snap ./ws1-snap1.tar.gz
```

That lets you move a workspace snapshot between hosts or keep an archive copy without changing the normal local snapshot workflow.

## Latest Verified Lifecycle Timing

On the bounded eight-workspace cached-rootfs benchmark (bootstrap preparation excluded), measured with the release binary on a shared two-CPU host (AMD EPYC 7763, load 4.05/2 for the committed-report run):

- cold workspace boot: `0.86s` at one up worker, `0.53–0.66s` at eight
- cold shutdown: `0.38s` at one up worker, `0.34–0.48s` at eight
- warm workspace boot: `0.96s` p50 at one worker, `~0.6s` median at eight
- warm shutdown: `0.42s` p50 at one worker, `~0.40s` median at eight

Each release carries a full p50/p95/p99 report taken with the binary it ships, along with the host it was measured on, in [docs/lifecycle-report.md](docs/lifecycle-report.md). Regenerate it with `ENCLAVE_LIVE_ITERATIONS=12 ./tools/perf/lifecycle-report.sh`, which needs a privileged host and a cached rootfs. The committed report (twelve cycles at one worker) agrees with the medians above: warm boot p50 `0.96s` and warm shutdown p50 `0.42s`; its cold tier measured boot `0.86s` and shutdown `0.38s`.

The validation host is shared with other work, so the spread is wide and the load matters more than the tree does. The report records the load average and the CPU count it was taken under for exactly that reason. In the committed-report run the eleven warm boots ranged 0.80–1.12s (one 4.76s outlier under a load spike) and warm shutdowns 0.38–0.52s; the medians are the number to compare, and the range is what a shared host does to them. Reproduce them with:

```bash
ENCLAVE_UP_WORKERS=1 ENCLAVE_CLEANUP_WORKERS=4 ./tools/perf/live-lifecycle.sh
```

The benchmark reuses a local cached rootfs and does not download bootstrap packages.

The report run pins one up worker so its numbers are comparable between releases. The daemon's own default is one start per core, so a plain `enclave up` on a larger host is faster than the pinned number: the pinned run is a floor. On this two-CPU host the eight-workspace fixture's cold boot measured 0.86s at one worker and 0.53–0.66s at eight workers across repeated December 2026 runs at load averages between 0.3 and 10; daemon-side phase timing (`ENCLAVE_PERF=1`, see [tools/perf/phases.sh](tools/perf/phases.sh)) puts the batch start itself at a 412ms median at eight workers, the remainder being sandbox start, client startup, and host contention. Cold boot has not been measured under 500ms end-to-end on this two-CPU host — the best sample recorded is 0.526s — while cold shutdown is consistently under 500ms.

These numbers are all for the stop-and-start tier. Pausing a running sandbox is the fast tier, and it keeps the processes and their memory; see the lifecycle tiers section above.

## Projects

A project is a dedicated daemon with its own state directory, socket, registry, policy, auth, and jobs:

```bash
sudo enclave project create alpha
sudo enclave project start alpha
sudo enclave --project alpha up
sudo enclave project destroy alpha
```

Unrelated applications should use separate projects. See the [Command Reference](docs/commands.md) for the project commands.

## TypeScript SDK

`packages/sdk` is the TypeScript client for the control API. It has no runtime dependencies and supports sandboxes, workspaces, `ensure`, buffered exec, files, operations, and event streams:

```ts
import { Enclave } from "@enclave/sdk";

const enc = await Enclave.connect({ socketPath: "/run/enclave/manager.sock" });
const ws = enc.sandbox("devbox").workspace("app");
await ws.ensure({ limits: { memoryMb: 1024 } });
const result = await ws.exec(["node", "--version"]);
console.log(result.stdout.toString());
```

An MCP stdio server in `packages/mcp` exposes the same workspace operations to agent frameworks. The Python client lives in `packages/python` and exposes the same resources with standard-library transport and typed errors. Run both with `make sdk-test`.

## Development

```bash
make check          # cargo fmt --check and cargo check
make clippy         # cargo clippy --all-targets -- -D warnings
make test-unit      # the unit suite, no privileges needed
sudo make test-integration   # namespaces, mounts, cgroups, and firewall rules
sudo make test-stress        # the churn and concurrency stress suites
```

The integration and stress suites are marked `#[ignore]`, because they need root and a host that can create namespaces, mounts, and loop devices. `make test` runs everything, so it needs the same privileges. Each integration test builds its own state directory and its own cached rootfs, so they do not touch a sandbox that is already running; `tools/perf/live-*.sh` follow the same rule for the live lifecycle benchmarks. See [CONTRIBUTING.md](CONTRIBUTING.md) for the conventions.

## Documentation

- [Architecture](docs/architecture.md)
- [Control Protocol](docs/protocol/index.md)
- [Runtime Details](docs/runtime-details.md)
- [Runtime, Preflight, and Services](docs/runtime.md)
- [CI and Test Fixtures](docs/ci.md)
- [Metrics](docs/metrics.md)
- [Plugins](docs/plugins.md)
- [Storage Layout](docs/storage.md)
- [Command Reference](docs/commands.md)
- [Enclavefile Reference](docs/enclavefile.md)
- [Configuration](docs/configuration.md)
- [Security](docs/security.md)
- [Limitations](docs/limitations.md)
- [Roadmap](docs/roadmap.md)
- [Lifecycle Latency Report](docs/lifecycle-report.md)
- [Performance Harness](tools/perf/README.md)
- [Contributing](CONTRIBUTING.md)

## Examples

The [Quickstart](#quickstart) section above covers the core workflow. For command details see the [Command Reference](docs/commands.md). For Enclavefile options see the [Enclavefile Reference](docs/enclavefile.md). For runtime behavior and networking details see [Runtime Details](docs/runtime-details.md).

## Tested Distributions

Enclave is validated across the following Linux distributions:

| Distribution | Kernel | Status |
|---|---|---|
| Debian 12 (Bookworm) | 6.1+ | ✅ Supported |
| Ubuntu 22.04+ | 5.15+ | ✅ Supported |
| Fedora 38+ | 6.2+ | ✅ Supported |
| Arch Linux | rolling | ✅ Supported |
| Alpine Linux 3.18+ | 6.1+ | ✅ Supported |

Any Linux distribution with a modern kernel, OverlayFS support, user namespaces, and idmapped mount support should work. If you encounter issues on an unlisted distro, please open an issue.
