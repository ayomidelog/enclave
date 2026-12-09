# Enclave

Run multiple isolated workspaces in one base system.

![Enclave demo: one rootfs, many isolated workspaces](docs/assets/demo.gif)

Each workspace gets its own processes, mounts, network, and `/home`, while all of them
share one prepared root filesystem. Parallel agents or services stop colliding without
five copies of the same toolchain. Built directly on Linux namespaces, OverlayFS, and
cgroup v2.

> **Isolation for your own workloads, not a VM boundary.** Enclave separates work from
> work. It is not designed to contain hostile code. See [Limitations](docs/limitations.md).

## Why

I was running several AI agents in parallel and needed each one isolated. Docker meant
five containers with identical copies of Node, Python, and everything else. I wanted one
environment with everything installed, split into isolated workspaces: shared global
tools, separate everything else. So I built it.

| | Enclave | Docker |
|---|---|---|
| Rootfs | One shared sandbox rootfs | Layered rootfs per container |
| Source | `debootstrap` or prebuilt rootfs | OCI images from registries |
| Config | One `Enclavefile` (TOML) | `Dockerfile` + compose file |
| Scope | Local dev isolation | Shipping and orchestration |

Linux only (kernel 5.12+ recommended). No macOS or Windows support.

## Install

Enclave runs as root (it creates namespaces, mounts, cgroups, and firewall rules), so
prefix commands with `sudo`.

**Release binary** (x86_64 Linux, runs on Ubuntu 22.04+ and Debian 12+):

```bash
curl -fL https://github.com/ayomidelog/enclave/releases/latest/download/enclave-linux-x86_64.tar.gz -o enclave.tar.gz
curl -fL https://github.com/ayomidelog/enclave/releases/latest/download/enclave-linux-x86_64.tar.gz.sha256 -o enclave.tar.gz.sha256
sha256sum -c enclave.tar.gz.sha256 && tar -xzf enclave.tar.gz
sudo install -m 0755 enclave-linux-x86_64 /usr/local/bin/enclave
```

**From source:**

```bash
sudo apt-get install -y util-linux iproute2 iptables e2fsprogs   # Debian/Ubuntu
git clone https://github.com/ayomidelog/enclave.git && cd enclave
./scripts/install.sh
```

Requirements: a modern kernel (5.12+ recommended for idmapped mounts) with OverlayFS
and user/PID/mount/network/UTS namespaces, plus `util-linux`, `iproute2`, and
`iptables` (either flavour, auto-detected). See the
[compatibility matrix](docs/compatibility.md). Upgrading from an older version:
**back up your state directory first if coming from 1.x**; upgrade adoption is covered
in the [compatibility matrix](docs/compatibility.md).

## Quickstart

The daemon starts on first use.

```bash
sudo enclave init        # scaffold an Enclavefile
```

```toml
[sandbox]
name = "devbox"
suite = "bookworm"
setup = ["apt install -y nodejs python3"]

[workspace.api]
name = "api"
run = "node server.js"
workspace_dir = "./project"
ports = ["127.0.0.1:3001:3000/tcp"]

[workspace.shell]
name = "shell"
```

```bash
sudo enclave up                                   # bring everything up
sudo enclave workspace enter devbox shell         # open a shell in a workspace
curl http://127.0.0.1:3001                        # reach a published port
sudo enclave workspace logs api --follow          # stream logs
sudo enclave workspace stats api                  # metrics
sudo enclave workspace cp devbox shell ./notes.md ws:/home/notes.md   # copy files in
sudo enclave down                                 # tear down
```

## Features

- **Shared rootfs, isolated workspaces.** Separate PID, mount, network, UTS, and user
  namespaces per workspace.
- **Resource limits.** Memory, disk quota, CPU, and process limits per workspace or
  sandbox, resizable while running (`enclave workspace resize`).
- **Three lifecycle tiers.** `pause` (~0.3 s, keeps memory and processes), `stop`/`start`
  (~0.9 s warm at one worker, ~0.6 s with parallel starts; keeps files), `destroy`.
  Idle workspaces can stop automatically.
- **Credentials.** Token-based auth providers and per-workspace `env_tokens`, injected
  only where declared and scrubbed from output. See [Security](docs/security.md).
- **Snapshots.** Local snapshots with portable export/import archives.
- **Recovery.** `enclave doctor --repair` reconciles stale state after a crash. Every
  lifecycle operation carries an operation id for tracing.
- **Hardening.** Capability dropping, seccomp deny rules, read-only `/proc/sys` and
  `/sys`, UID-authenticated socket, host-local and metadata network blocks.

## Example: parallel AI agents

One toolchain, three isolated agents:

```toml
[sandbox]
name = "agents"
setup = ["apt install -y git nodejs python3"]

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

Each agent gets its own `/home`, process tree, network namespace, logs, and lifecycle
controls. Host project directories are mounted through idmapped bind mounts.

## Performance

Eight-workspace cached-rootfs benchmark (bootstrap preparation excluded), median of
twelve cycles at one up worker on a shared two-CPU host (load 4.05/2): cold boot
**0.86 s**, cold shutdown **0.38 s**, warm boot **0.96 s** p50, warm shutdown **0.42 s**
p50. With eight parallel start workers the same fixture measures cold boot **0.53–0.66 s**
and cold shutdown **0.34–0.48 s** across repeated runs; the daemon-side batch start
itself profiles at a 412 ms median. Cold boot has not been measured under 500 ms
end-to-end on this two-CPU host (best sample 0.526 s), while cold shutdown is
consistently under 500 ms. Full p50/p95/p99 report, host metadata, and methodology:
[docs/lifecycle-report.md](docs/lifecycle-report.md). Regenerate it with
`ENCLAVE_LIVE_ITERATIONS=12 ./tools/perf/lifecycle-report.sh`.

## Documentation

| | |
|---|---|
| [Architecture](docs/architecture.md) | [Command Reference](docs/commands.md) |
| [Runtime Details](docs/runtime-details.md) | [Enclavefile Reference](docs/enclavefile.md) |
| [Storage Layout](docs/storage.md) | [Configuration](docs/configuration.md) |
| [Bootstrap methods and rootfs sharing](docs/configuration.md) | [Lifecycle and shutdown controls](docs/runtime-details.md) |
| [Security](docs/security.md) | [Limitations](docs/limitations.md) |
| [Compatibility and upgrading](docs/compatibility.md) | [Roadmap](docs/roadmap.md) |

## Development

```bash
make check            # fmt + cargo check
make clippy
make test-unit        # no privileges needed
sudo make test-integration
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Tested on Debian 12, Ubuntu 22.04+, Fedora 38+,
Arch, and Alpine 3.18+; any distro with a modern kernel, OverlayFS, user namespaces, and
idmapped mounts should work.

## License

MIT. See [LICENSE](LICENSE).
