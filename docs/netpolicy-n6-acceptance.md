# N6 acceptance: latency budgets, soak, and final verification

N6 replaces the sub-second splice smoke with millisecond-scale
latency budgets, soaks the privileged suite, and sweeps every gate
before declaring the network policy track done.

## Deliverables

- **Perf harness**: in-process latency budgets without spawn
  overhead. Engine decisions (T1/T2/T3/T4 plus answer
  collapse) assert p99 under 1ms; TLS/HTTP/invalid peeks and
  URL parse/match assert p99 under 500µs; a steady-state pump
  relay over loopback asserts p99 under 5ms. Measured
  baselines (p99): decisions 15–32µs, peeks sub-44µs, URL
  ops sub-34µs, pump relay ~630µs.
- **Bounded soak**: three consecutive privileged E2E runs,
  all green, exercising every phase (DNS, SNI, lists, feeds,
  expiry, profiles, URL, MITM, governance, crash recovery).
- **Final sweep**: fmt, clippy `-D warnings`, workspace
  units, SDK suites, privileged E2E, `check-errors`, and a
  branch-wide commit review, all green.

## Exit criteria and evidence

- `cargo test -p enclave-netpolicy --test perf` and the netd
  pump perf test pass with the budgets above (run with
  `-- --nocapture` for the full report).
- Three straight `netpolicy_apply` privileged runs green.
- `check-errors` passes; `check-schemas` passes except the
  pre-existing openapi generator drift (documented in N4,
  untouched by this track).

## Residuals and handoff

- A true 24h soak and external adversarial review remain
  outstanding; the bounded soak plus per-commit E2E runs
  stand in.
- IPv6 stays T1/T2-only and fixture-only on this v4 fleet.
- See `docs/limitations.md` for the full N6 envelope.
