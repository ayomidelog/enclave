# N5 acceptance: governance layers, ceilings, metrics, SDKs

N5 puts governance above workspace documents: a stored system layer
merges into every enforcement compile, allow ceilings bound what
lower layers may grant, live forwarder counters answer queries, and
both SDKs cover the network API.

## Deliverables (N5-A–N5-D)

- **N5-A**: system layer store (`network/layers/system.json`,
  generations, file lock) merged ahead of expansion on every
  enforcement compile (apply, repush, fresh pins, effective
  views); `GET`/`PUT`/`DELETE /v1/network/layers/system`;
  `network layers system show/set/clear`; full re-apply of all
  documented workspaces on write; `show` surfaces the stored
  layer. Same-generation reinstalls evict the workspace DNS cache
  on install (cached hits past a re-render relay without
  re-inserting pins).
- **N5-B**: live ceiling proof. Ceilings gate statically at
  compile time (over-broad allows fail the apply) and re-check
  dynamically granted names at runtime; the E2E proves the
  runtime half through an allow-list under a fitting ceiling.
- **N5-C**: live metrics. A `StatsRequest`/`StatsSnapshot`
  control round-trip (id-multiplexed, reap-safe) reads the
  running netd's counters, served at `GET /v1/network/stats`
  as `{running, stats|null}` and through `network stats`.
  Reads never start the supervisor.
- **N5-D**: typed network SDKs. TypeScript `NetworkResource`
  and Python `Network` cover lists, learn, profiles, CA,
  stats, system layers, validate, and explain, with
  mock-daemon suites asserting paths, methods, and bodies.

## Exit criteria and evidence

- Gates green at every commit (fmt, clippy `-D warnings`,
  workspace units, SDK suites where touched).
- The privileged E2E proves: a system deny overrides a
  workspace allow with system attribution and clearing
  restores it (gen 2, no workspace generation bumped); a
  ceiling denies an outside list grant with `ceiling:system`
  attribution (gen 8); live stats count real traffic.
- Engine authority needs no changes: deny-anywhere-first
  plus per-layer ceiling checks already order governance
  above workspace intent.

## Residuals and handoff

- Project and template layers stay rejected: workspaces carry
  no project identity, so there is nothing correct to merge
  them against.
- Governance writes re-apply warn-only per workspace: a
  workspace whose merged bundle stops compiling (e.g. a
  ceiling its static rules exceed) keeps its previous
  enforcement and logs, rather than failing the write.
- Metrics are process-lifetime: a netd respawn resets the
  counters (the shutdown flush logs the final snapshot).
- Workspace rules/mode/monitor SDK gaps predate N5 and stay;
  N5-D covers the global N3–N5 surface only.
