# N2 acceptance: connection-host enforcement (SNI/Host)

Phase N2 (PRD §24.3) enforces on what connections actually target,
closing the shared-IP and DNS-bypass gaps. This note records what was
built, where each exit criterion is proven, and what N2 explicitly
leaves for later.

## Deliverables (N2.1–N2.7)

| ID | Deliverable | Where |
|---|---|---|
| N2.1 | Transparent proxy in `netd`: original-destination recovery, TLS peek/ClientHello parser, plain HTTP host parsing, splice | `crates/enclave-netd/src/proxy.rs`, `crates/enclave-netpolicy/src/peek.rs` |
| N2.2 | SNI/IP consistency check, no-SNI and ECH policies, unknown-protocol handling | `proxy.rs` (`verify_sni_ip`, `allow_no_sni`, `ech`, `unknown_protocol`), `decide.rs` (`name_admitted`) |
| N2.3 | Deny responses (TLS close/alert, HTTP 403 body, reset/drop) | `proxy.rs` (`DenyHow`, block page) |
| N2.4 | Explicit proxy mode with env injection | `proxy.rs` (provenance routing, CONNECT, stub resolve), `src/workspace/exec/mod.rs`, `src/network/policy_doc.rs` |
| N2.5 | Per-workspace resource limits; fail-closed supervision and health checks | `proxy.rs` (1024/conn, 10 s handshake, 64 KiB headers, 4096 records, configurable idle), `src/network/netd.rs` (supervise + repush) |
| N2.6 | Block-page and sinkhole behavior | `DEFAULT_SINKHOLE_V4`, nftgen redirect/allow, `enforce.rs` deny answers |
| N2.7 | `enforcement = "sni"` as default for presets that use domains | `crates/enclave-netpolicy/src/preset.rs` (already SNI; pinned) |

Key design points proven live in-session: REDIRECT rewrites daddr to
127.0.0.1 while oif stays the egress device (filter accepts the
rewritten port explicitly); `skb_scrub_packet` clears marks at the
netns boundary (host holes are port-matched, never mark-matched);
`SO_ORIGINAL_DST` reports the listener itself for direct dials
(provenance compares against `local_addr`); rule matchers stay OR'd
by contract with a T3-side name gate on top.

## Exit criteria and evidence

PRD acceptance: *"adversarial suite passes B6–B8, B10–B13, B15 as
specified; killing `netd` yields zero unauthorized egress; added
connect latency within targets; handshake slow-loris and fragmentation
cases bounded."*

Proven by the hermetic privileged E2E
(`tests/integration/netpolicy_apply.rs`) plus unit/harness pins:

- **B6 (CNAME cloaking)**: first-party name allowed but chaining to a
  denied tracker resolves to nothing (chain-aware scan); unit-pinned
  for both CNAME modes.
- **B7 (shared IP)**: one address splits by SNI (allow + deny records
  on the same `dst_ip`).
- **B8 (SNI spoofing)**: per-name resolver observations; an allowed
  SNI aimed at another name's address denies with `sni_ip_mismatch`.
- **B10 (ECH)**: ECH hellos block by default live; `outer-sni-only`
  evaluates the outer name (unit); relayed HTTPS answers lose their
  ECH parameter (enforce harness).
- **B11 (QUIC)**: `udp dport 443` drop renders above every portless
  accept (live ruleset order); only a rule naming the port wins over
  protocol drops (unit order pin).
- **B12 (fragmentation/slow-loris)**: incremental peek units
  (`NeedMore` until the record/head completes); a 12 s drip waits out
  the 10 s handshake deadline, then closes silently.
- **B13 (smuggling)**: strict parser units (obs-fold, duplicate Host,
  CL+TE) plus a live duplicate-Host close; transparent CONNECT
  resets like unknown bytes.
- **B15 (redirects)**: a 302 to a denied name fails on hop two at the
  block page, both through the injected proxy and direct via the
  sinkhole.
- **netd kill**: SIGKILLed `netd` makes REDIRECT refuse fast (no hang,
  no splice); the supervisor respawns and repushes (resolution
  recovers within the poll budget).
- **Latency**: five sequential hello splices average under 500 ms in
  the E2E (guards seconds-scale regressions); the millisecond target
  stays with the N6 perf harness, which measures without spawn
  overhead.

Also covered: transparent allow/deny/HTTP-403/ECH/unknown/no-SNI
splices with T3 records, explicit CONNECT/absolute-form serving with
records, proxy env injection into execs, proxy-served default
sinkhole plus operator-owned sinkhole reachability, configurable idle
timeout firing live, and N1's crash-recovery phase intact.

## Residuals and handoff

`docs/limitations.md` carries the N2 envelope additions: no URL
rules/CA/interception (N4), no lists/feeds/learn (N3), no governance
(N5); explicit env injection covers foreground exec only (not
detached or streaming); custom `tls_ports` extras to host-local
destinations stay host-dropped; millisecond latency targets await the
N6 harness; external review and 24 h soak still outstanding.

Branch: `feat/netpolicy`. Gates: `cargo fmt`, `cargo clippy --workspace
--all-targets -- -D warnings`, `cargo test --workspace`, and the
privileged E2E above.
