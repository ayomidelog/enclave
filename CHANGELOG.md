# Changelog

## Unreleased

## 3.0.0 - 2026-12-09

### Added

- v1 HTTP/JSON control API on the daemon socket: typed envelopes, capability discovery, lifecycle, `ensure`, buffered exec, operations, idempotency, events, files, project `up`/`down`, daemon stop/drain.
- `enclave-protocol` and `enclave-client` crates; JSON Schema and OpenAPI under `schemas/v1/` with a CI drift gate.
- `--json`/`--porcelain` CLI output with protocol exit codes; `--non-interactive`/`--yes` for automation; `--log-format` plus structured JSON daemon logs.
- TypeScript and Python SDKs: ensure, exec, files, events, leases, templates, processes, jobs, snapshots, cloning, stats.
- Buffered exec: inline stdin, per-command env/secrets, cwd validation, terminating-signal reports.
- Streaming exec/files/logs/stats over `enclave-stream/1` with stdin, cancellation, PTY/resize, WINDOW flow control, and credential scrubbing.
- File API: per-request `max_bytes`, `?archive=tar|tar.gz`, binary reads; `workspace cp` with overwrite, recursion, and mode controls.
- Templates: local build/list/show/instantiate/remove, TOML builds with `extends`, semver resolution, provenance.
- Snapshots: labels, `keep` pins, TTLs, GC, verify/diff, named delete, cancellable archive export; clones with lineage and partial rollback.
- Dedicated and shared-daemon projects: roles, quotas, fair-queued workers, usage, project-filtered reads, `up` selectors.
- Workspace network policy: presets, CIDR/port rules, FQDN and ingress rules, published-port source filtering, live updates.
- Domain network policy: DNS/packet/SNI/URL enforcement, lists/feeds, learn mode, TLS interception, governance layers, ceilings, presets.
- Auth-provider plugins with rotating credentials; per-command credential re-resolution; namespaced `auth store`.
- Plugin system: signed artifacts, Landlock isolation, lifecycle/sink/storage/auth hooks, supervision, full management CLI.
- MCP adapter: workspace, exec, files, snapshot, logs, and stats tools plus `enclave://` resources.
- Operations: `?async=true`, cooperative cancel, explicit ids, results/codes/UIDs in records, per-operation logs, sandbox waits, project-scoped idempotency.
- Lifecycle control: drain mode, TTL/connection-bound leases with `on_release`, lease list/revoke CLI.
- Audit: hash-chained log with verify/export, per-project chains, authorization-denial entries.
- Events: OOM/pids/quota, operation phases, idle-stop/retention, port, and cleanup-incomplete events.
- Health: typed checks with wedge signal, runtime log level, daemon/sandbox stats, queue metrics, opt-in Prometheus endpoint.
- `ensure` with nested patches, network-only changes, waits, and create-race retries.
- `network learn` aggregates decisions and generates candidate rules.
- Enclavefile JSON Schema, typed diagnostics, walk-up discovery; `validate --file`.
- Project-local `enclave.toml` discovery with effective-config reporting.
- Runtime manager: install/list/use/remove/verify/upgrade; host preflight; systemd service commands; Ed25519 install verification.
- Release SBOM/provenance attestations; cargo-deny/audit supply-chain gates.
- Pause/resume with port withdraw/restore, audited reconciled states, re-applied policy.
- Operator tools: `inspect`, `trace`, `bug-report`, completions, socket-group access, `@enclave/testing` fixtures, composite GitHub Action, ephemeral daemons.
- Conformance suite: multi-step fixtures, captures, event-stream steps; broadened route coverage.
- Small contract fixes: `absent` waits, audit actor filters, template scope errors, `QUEUE_FULL`, truthful capability flags.
- Per-project usage history: per-sweep samples with 30-day retention, `usage/history` API with raw/minute/hour/day bucketing, `project usage --history`, SDK projects surface.
- Runtime signature enforcement by default (embedded release key, operator trust-file override, uniform across Rust/TS/Python installers); npm and PyPI registry publishes with one-version release tooling; SDK `enclave.toml` connection discovery.
- Per-plugin UID/cgroup/seccomp isolation with `cpu_shares` fair weights.
- Per-sandbox and per-workspace policy ACLs (`--sandbox`/`--workspace` rule scopes).
- Sibling service discovery: `<workspace>.<sandbox>.enclave` names, `services` API/CLI/SDKs.
- Snapshot storage dedup: unchanged files hardlinked against the previous snapshot, read-only sealing, copy-on-restore.
- Sandbox mesh links: selective workspace-to-workspace flows (nftables bridge table plus port isolation), `network mesh` CLI, mesh API, SDK methods.
- Complete daemon file API: stat, mkdir, remove, rename/move, copy, checksums, ranged reads, framed streaming upload; SDKs expose the full surface.
- Framed archive upload/download for files (`archive` meta extracts tar/tar.gz into a directory; `?archive=` renders one), plus sandbox `execSetup` (daemon setup cache included) and host-local rootfs cache fetch/import/export in both SDKs.
- Typed SDK returns for status, stats (aggregate and per-workspace), daemon health, doctor/startup reports, replacing `Record<string, unknown>` there.
- Auth tokens envelope-encrypted at rest (per-token DEK wrapped by a versioned KEK keyring outside the state dir; namespace/name bound as AEAD associated data, so moved/renamed token files fail to decrypt). Legacy plaintext upgrades on load; `enclave auth rewrap` re-seals under the current key version, resumably. Injection/scrubbing behavior unchanged.
- SDK parity: daemon lifecycle (ensure/start/stop/drain/log-level/doctor) without shelling to the CLI, typed `capabilities()`, workspace pause/resume, sandbox templates and `rebuild()`, exec env/secrets/stdin/background-job adoption, lease renew/reacquire, transport pooling with retry, eviction candidates, network decision-log streaming. TypeScript SDK ships dual ESM+CJS builds.

### Changed

- A declined confirmation fails with exit 8 instead of succeeding silently.

### Fixed

- Mount namespaces go private before any workspace mount exists.
- TLS relays half-close and linger so final flow-control frames don't break the pipe.
- Bulk start serializes against same-sandbox operations.
- Snapshot import stages with a backup of replaced snapshots.
- `daemon stop` waits for real exit and escalates past stuck daemons; the daemon protects itself in its own cgroup under workload pressure.
- Finished job records are purged past retention instead of accumulating forever; release checksum lines must name the archive.
- Startup reconciliation no longer bricks daemon boot on one broken workspace record; per-item repair is parallel and best-effort with degraded state reported by `doctor`. Sandbox destroy no longer strands usable state or leaks the shared bridge.
- Rate limiting is per (uid, project) under the shared global cap, so one project's flood cannot starve a sibling project's ensures.

## 2.4.2 - 2026-10-24

### Fixed

- A second `workspace exec` no longer hangs behind the first; per-workspace helper pool with no default cap.
- Cancellation handles per command with no helper-pool races; serialized log appends.

## 2.4.1 - 2026-10-23

### Fixed

- Foreground exec outlives the helper deadline plus margin; client disconnect cancels via the helper group.
- Dead helpers are typed, killed, and evicted like timeouts.
- Concurrent first commands start helpers on unique sockets; losing starters are killed, not orphaned.
- One in-flight exec per workspace with a private queue; disconnected queued clients free capacity.
- Failed requests log their sandbox/workspace target.
- Descendant cleanup waits on group exit with SIGKILL escalation; no fixed sleeps.

## 2.4.0 - 2026-10-22

Registry schema stays v1: 2.3.2 reads the record but drops the new fields on write, so re-apply idle, retention, and pin settings after a rollback.

### Added

- Activity tracking and lifecycle sweep: idle stop plus retention destroy.
- Foreground/background jobs with ids, identity, TTLs; `exec --background`, `jobs`, `keep`, `cancel`.
- Running-workspace caps with reserved capacity; `keep_running` pins.
- Daemon CPU/process defaults for workspaces.
- PID-namespace process counts separate from cgroup task counts; richer `ps` output.
- Doctor idle/pressure/detached checks with lease-checked idle repair.
- Separate exec worker pool with per-workspace admission queues.
- Cancellation via verified helper groups with deadline escalation.
- Loaded-host lifecycle benchmark check.

### Fixed

- Long exec no longer starves control workers; full exec queues reject with `rate_limited`.
- Descendants holding stdio no longer wedge helpers; unresponsive helpers are evicted.
- Signalling verifies PID start times; unverified detached jobs count as dead.
- Foreground exit reaps background descendants; `--background` keeps work explicitly.
- Command drain no longer busy-spins after pipes close.
- Missing `cp` sources report the path; tar's real error wins.
- Idle repair rechecks under the lease before stopping.
- Exec slots release on every outcome including panics.

### Changed

- Idle stop releases mounts without cross-workspace dedup.
- Sweeper, doctor, and dispatcher share one lock order and stop path.
- Dependencies refreshed on Rust 1.85 with a declared MSRV.
- Leak check excludes the harness daemon from runtime counts.

## 2.3.2 - 2026-10-15

### Added

- Enclavefile `[sandbox]` `mirror` for non-default Debian mirrors.

### Fixed

- Memory-only resize works on host-directory workspaces.
- Disk budget enforced at allocation under the lock for create and resize.
- Failed `up` restores the previous workspace definition.
- Runtime logs always get the scrubbed copy; `--no-scrub` only affects display.
- `policy allow/deny/clear/set_default` restricted to root.
- `--uid` refuses >32-bit values instead of truncating to uid 0.
- Sandbox `memory_mb` overflow checked instead of saturating.
- Dead sockets report once with the fix.
- `cleanup_last_errno` cleared when there is no errno.
- Host-command deadlines resume with remaining time after EINTR.

### Changed

- Latency recorded by the request wrapper timer.
- One shared bounded thread pool for up/teardown/ps/stats.

## 2.3.1 - 2026-10-04

### Fixed

- Exec replies accepted up to the capture size; the client ceiling derives from the capture limit.

## 2.3.0 - 2026-09-29

### Added

- `env_tokens` accepts any well-formed name with derived store slots.
- Named token slots listed by `auth list/login/logout`.

### Changed

- Credentials re-resolved before every daemon-run command.
- Stored-name rules: providers or derived slots, `_` valid first only.

## 2.2.0 - 2026-09-29

### Fixed

- A wipe racing a start no longer orphans workspace directories.

## 2.1.0 - 2026-09-29

Adds optional workspace `owner` plus the token layout it names. Additive: 2.0.0 loads the record but drops `owner` on write, so keep shared-namespace tokens if you might roll back.

### Added

- User-scoped auth tokens selected by workspace `owner`.
- `auth store --user` provisions from stdin with exit-status outcomes.
- `auth list/logout --user`; append-only auth audit log.
- Exec output scrubbing with `--no-scrub` escape hatch.

### Changed

- `auth` commands take `--state-dir`.
- Exec runs through the daemon (buffered); `--no-scrub` keeps streaming.

## 2.0.0 - 2026-09-26

### Breaking

One-way upgrade: a newer registry is refused outright, so back up the state dir before upgrading; nothing below is reversible by reinstalling alone.

- Versioned registry, migrated in memory on read and persisted by the next mutation. Read-only commands never rewrite it.
- Responses carry `operation_id`; failures carry stable `code`. Strict clients must accept the new field; match on codes, not messages.
- Workspace cgroups named from sandbox/workspace ids, not pids. Legacy cgroups are still removed.
- Bridge/NAT rules comment-tagged by generation; first start retires the old generation. Review host firewalls managed by other tooling.
- Every lifecycle wait is bounded and names its override variable; hosts slower than the defaults must raise them (see Runtime details).
- `wipe` without a readable confirmation now exits non-zero saying nothing was deleted. Script via stdin answers.

### Added

- Two-way `workspace resize` (memory + disk) with superblock verification and smallest-workable-allocation errors.
- Sandbox `resize`, disk budgets against workspace totals, Enclavefile budget declarations.
- Lifecycle journal: one operation id per request, durable records, startup reconciliation.
- Machine-readable error codes on every daemon failure.
- Stop/destroy cleanup certificates verified against the host.
- Pre-stop resource inventory compared after cleanup.
- `doctor` host-capability, network, loop, orphan, and journal checks plus `--repair`.
- Per-sandbox lifecycle leases.
- Bounded, named lifecycle deadlines surfaced on timeout and in status.
- Registry schema versioning with ordered read-path migrations.
- Storage tier/backing visibility in status output.
- Pause/resume via cgroup freeze with port withdraw/restore.
- Per-operation phase timings and `tools/perf/phases.sh`.
- Published lifecycle latency report with host provenance.
- Per-tier live benchmarks (pause, quota, ports, loaded).
- Privileged lifecycle suite in CI with host capability checks.

### Changed

- In-namespace session setup runs in-process, no bootstrap shell.
- Veth peers created inside the target netns.
- Cached rootfs mounted shared and immutable instead of copied.
- Batched `ip` calls; command results replace readiness polling.
- Registry lock released across host work with identity-checked commits.
- Intent records written together; namespace refs and journal notes skip `fsync`.
- Event-driven waits throughout (shutdown pipe, pidfds, inode-identified log follow).
- Graceful runtime exit with bounded cgroup-tree termination.
- Destroy/wipe report per-resource outcomes; force mode reports what it couldn't release.
- `workspace cp` streams bounded, cancels on disconnect, leaves no partial target.

### Fixed

- Starts replace their own leftover bridge interfaces instead of stranding octets; foreign interfaces still respected.
- Unreadable wipe confirmations exit non-zero without deleting.
- Stops settle exec-transient runtimes, tolerate mid-inspection exits, recognize all launcher command lines, and never clear live records.
- Failed starts end their sessions; wipe/destroy re-resolve under the lock; repair never deletes live or building state.
- Cleanup never touches foreign mounts/interfaces and names holding pids on failed unmounts.
- Private `/tmp` fixed (linked, writable, quota-aware) with doctor coverage.
- Failed resizes leave image and filesystem consistent; partial images removed.
- Bounded operation journal; draining-aware cgroup removal with attempts reported.
- Dead runtimes release host resources before their records clear; interrupted transitions close at next start.
- Workers survive panics; poisoned locks don't wedge the publisher; state lock can't be deleted from under its owner.
- Published ports bounded per port and total with deadline-closed listeners.
- Snapshot retention keeps newest on timestamp ties; creates claim names before visibility.
- Metadata copies follow explicit precedence; empty rootfs starts refused with repair.
- Limit overflows rejected; Enclavefile omissions no longer clear allocations.
- Bridge setup refuses conflicting host subnets, naming interfaces first.

## 1.0.8 - 2026-09-15

### Added

- `pause`/`resume` freezing the sandbox cgroup in place.
- Bounded `workspace.start_many` plus the cached-rootfs lifecycle benchmark.
- Per-workspace OverlayFS upper layers on quota images; opt-in `clear_tmp_on_restart`.

### Changed

- Enclavefile `run` commands launch async in the workspace cgroup.
- Faster stops: cgroup-v2 termination, bounded fan-out, one mountinfo snapshot, overlapped teardown.
- Unique pivot-root paths per workspace.

### Fixed

- Detached commands join their cgroup before forking.
- Helper startup tolerates socket races; active helpers never replaced.
- Pause failures preserve ports; bulk reconcile keeps existing allocations.

## 1.0.7 - 2026-08-10

### Added

- Opt-in digest-keyed `up`/`restart` setup caching.
- Repeatable perf-harness workloads plus `--verbose` phase timing.

### Changed

- Direct `mount(2)` sandbox bind mounts.
- Bounded workers and lock-free host work across lifecycle paths.
- Planned, concurrent `workspace wipe` with per-resource commits.
- Serialized bridge/NAT init separate from workspace networking.
- Single-traversal Rust tar copies without a host subprocess.
- Benchmark reports ignored; canonical commands live in `tools/perf/README.md`.

### Fixed

- Setup-cache paths validated against escape.
- Benchmark reports warm-start and persistent-exec timings.

## 1.0.6 - 2026-08-10

### Added

- Persistent exec session helpers with validated runtime identity.
- `workspace cp --gzip` for directory transfers.
- Bounded worker pools for startup, cleanup, stats, and status.

### Changed

- Planned batch `workspace wipe` with confirmed per-resource deletion.
- Registry generations with lock-free host work and identity-checked commits.
- Lock-free snapshot creation and unlocked workspace creation.
- Concurrent bridge/NAT-safe starts, explicit setup cache, single-traversal copies.
- Nonblocking output drain, short helper sockets, gzip-aware transfers, `--verbose` phase timing.

### Fixed

- Malformed helper requests rejected without killing the helper.
- Dead pidfds no longer read as live runtimes.

## 1.0.5 - 2026-08-10

### Added

- Namespace descriptor reuse with post-shutdown invalidation.
- Bounded health histograms and lifecycle counters.
- `workspace cp --progress`; deterministic perf fixtures; bitmap IP allocation.

### Changed

- Single mountinfo parse per cleanup transaction.
- Direct producer-to-extractor copies; `splice` before `sendfile`.
- Privileged transfer/lifecycle measurements documented.

## 1.0.4 - 2026-08-10

### Added

- Fingerprinted rootfs cache index with hit/miss metrics.
- Separate control and transfer queues; `sendfile` copies; `copy_file_range` snapshots.
- Daemon health metrics; perf regression gating and benchmark commands.

### Changed

- Single-traversal tar copies preserving mode and timestamps.
- Reflink-first snapshot cloning.
- Archive perf threshold in CI.

### Fixed

- Unsafe copy targets, traversal, symlinks, and existing destinations rejected.
- Wrapped tar flags kept separate from the executable.

## 1.0.3 - 2026-08-06

### Added

- Snapshot archive export/import; `workspace resize` for managed disks.
- Host-workspace `workspace cp` with `ws:/` paths.
- `doctor --repair` for stale state and ownership metadata.

### Changed

- Destructive commands require a running daemon unless `--start-daemon` is given.
- Exclusive daemon state lock with ownership metadata.

### Fixed

- Idempotent destroy; deepest-first nested unmounts; safe registry repair.
- Unmount failures name target, errno, and holders.
- Copy validates entries in staging and commits only to absent destinations.

## 1.0.2 - 2026-07-12

### Changed

- Repo verification only rejects unresolved TODO/FIXME/XXX markers.

### Fixed

- Green Rust CI, stable batch-stop assertions, current version strings in tests.

## 1.0.1 - 2026-07-12

### Added

- `rootfs export/import/fetch` for prebuilt cached rootfs archives.
- Prebuilt-rootfs hosting docs with `cached_rootfs` bootstrap.

### Changed

- Startup fails closed on unready networking.
- `up`/`down` autostart respects project config.
- Runtime files written against the live workspace root.
- Batched parallel sandbox shutdown.
- Faster large-sandbox startup via caching and collapsed setup.

### Fixed

- Invalid registry data no longer silently becomes empty.
- Helper resolution fixed for library/test-driven startup.
- Auth visibility reflects usable tokens only.
- Large sandbox paths scale with workspace count.
