# Changelog

All notable changes to `@enclave/sdk` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this package
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with the
pre-1.0 rule below.

## Compatibility policy

- The SDK implements control API protocol **v1** (`Enclave-Protocol: 1`). A
  given SDK release works with any daemon speaking protocol v1 within the
  range the daemon advertises in `GET /v1/daemon`; `Enclave.connect()` fails
  loud on a protocol mismatch instead of guessing.
- Pre-1.0 (`0.x`): minor versions may break APIs. Patch versions never break
  public APIs.
- At 1.0.0: public APIs break only on major versions. Deprecated APIs stay
  for at least one minor version and are marked `@deprecated` in the types.
- Generated types (`src/generated.ts`; `src/types.ts` imports its enums from there) track the
  daemon's `schemas/v1` surface; regenerating is part of the build, and CI
  fails on drift.

## [Unreleased]

## [3.0.0-pre]

### Added

- Dual ESM + CJS builds (`dist/esm`, `dist/cjs`) with a conditional `exports`
  map, so both `import` and `require` (and bundlers) resolve this package.
- Daemon lifecycle without shelling to the CLI: `ensureDaemon()` bootstrap
  (spawns the daemon when nothing answers) plus `stopDaemon`/`drainDaemon`/
  `setLogLevel`/`doctor`/`startupReport`, and typed `capabilities()`
  discovery.
- Complete file API: `stat`, `mkdir`, `remove`, `rename`, `copy`, `checksum`,
  ranged `readRange`, and framed streaming `writeStream`.
- Workspace `pause()`/`resume()`, `streamNetworkLog()` (per-workspace and
  daemon-wide), `evictionCandidates()`, sandbox templates resource and
  `rebuild()`, lease `renew()`/`reacquire()`.
- Exec parity: background jobs with adoption (`waitForJob`), buffered stdin,
  env/secrets on buffered and streaming exec, output caps.
- Resilient transport: keep-alive connection pooling, retry on connection
  errors with idempotency keys, `upgrade()` teardown.
- `sandbox.execSetup()` / `execSetupCommands()` over the daemon exec-setup
  route, with setup-cache keying (`cacheSetup`, command list, index).
- `enclave.rootfs()` local cache maintenance: `fetch`/`import`/`export`
  of rootfs-cache tar archives (system `tar`/`curl`, mirroring the CLI).
- Files `readArchive()` download and `uploadArchive()` extraction upload.
- Typed returns: workspace `status()`/`stats()`, sandbox `status()`/`stats()`,
  `health()`, `doctor()`, `startupReport()`, aggregate/full `stats()`.

## [0.1.0]

### Added

- TypeScript client for the Enclave v1 control API: sandboxes, workspaces,
  files, exec (buffered and streaming), jobs, leases, snapshots, templates,
  operations, projects, network policy, mesh links, ports, events, and
  daemon health/stats/preflight.
- Socket, SSH-tunnel, and TLS+token transports, including connection-bound
  leases and spawned ephemeral daemons.
