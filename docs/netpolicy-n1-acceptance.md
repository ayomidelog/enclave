# N1 acceptance: DNS + packet enforcement

Phase N1 (PRD §24.2) delivers domain allow/block lists through DNS-fed IP
sets with a hard packet default. This note records what was built, where
each exit criterion is proven, and what N1 explicitly leaves for later.

## Deliverables (N1.1–N1.8)

| ID | Deliverable | Where |
|---|---|---|
| N1.1 | DNS enforcement (allow/deny, wildcards, `on_deny`, CNAME/HTTPS handling, rebinding, answer-time collapse) | `crates/enclave-netd`, `crates/enclave-netpolicy` |
| N1.2 | nft generator (per-workspace table, dynamic timeout sets, atomic apply) | `src/network/nftgen.rs` |
| N1.3 | Daemon-side insertion channel with capacity limits | `src/network/netd.rs` (gate), `crates/enclave-netd` (client) |
| N1.4 | Port-53 redirect, DoT/QUIC drops, hardcoded protections | generator + `enclave-netd` |
| N1.5 | Live apply, conntrack revocation on narrowing | `src/workspace/network_policy.rs`, `src/network/revoke.rs` |
| N1.6 | Presets with versioning and drift reporting | `crates/enclave-netpolicy/src/preset.rs`, `src/network/policy_doc.rs` |
| N1.7 | IPv6 parity (detection, dual-stack, suppression), ingress sources | `src/network/veth.rs`, `src/network/nftgen.rs`, `src/network/publish/filter.rs` |
| N1.8 | Enclavefile syntax, CLI, `NETWORK_*` errors, capability flags | `src/enclavefile.rs`, `src/cli/network.rs`, `src/commands/network/` |

Rollback is store-then-apply: a failed apply leaves the previous document
and ruleset in place (`nft -f` is transactional), and the previous
generation stays live in `netd` until a push succeeds.

## Exit criteria and evidence

PRD acceptance: *"with `default = "deny"` and one allowed domain, tests
prove allowed host reachable and all else unreachable by name, by IP, by
custom resolver, and by DoT; policy narrowing cuts existing flows within
1 s; apply is atomic under injected failures; B1–B5, B18, B20, B23 pass."*

All items are proven by the hermetic privileged E2E
(`tests/integration/netpolicy/ (per-area files)`, fake upstream on `127.0.0.2:53`,
no internet) plus unit/harness pins:

- **By name**: allowed name resolves, unlisted names NXDOMAIN (collapse).
- **By IP (B1)**: hardcoded `8.8.8.8:443` dies at T1; denied counters rise.
- **By custom resolver (B2)**: explicit `8.8.8.8` resolver redirected to
  `netd`; allowed names answer, denied names collapse.
- **By DoT (B3)**: `tcp dport 853` drop pinned and connected against live.
- **Narrowing < 1 s**: measured ~65–70 ms end to end (compile, nft swap,
  `netd` push, netlink revocation); asserted `< 1 s`.
- **Atomicity**: `nft -f` proven transactional in-session (a script with
  `destroy` plus a syntax error failed and left the previous table
  intact); invalid bundles reject in `store_doc` before any kernel or
  `netd` mutation.
- **B4**: DoH interval sets plus 443 drops render; under default-deny a
  DoH-shaped destination drops at T1. Set contents need N3 feeds.
- **B5**: RFC1918/metadata answers SERVFAIL unless an allow rule lists
  the CIDR for that name; holds in monitor mode too.
- **B18**: without v6 egress, AAAA suppresses to empty NOERROR (a fake
  AAAA record proves the test would catch a leak); dual-stack rulesets
  and family-split insertion are unit-pinned.
- **B20**: rewritten `resolv.conf` changes nothing; answers still come
  from `netd` via the redirect.
- **B23**: TTL clamp (30–3600) pinned both directions, T1 grace window
  pinned in the harness, per-rule (65,536) and per-workspace set caps
  pinned.

Crash recovery is also covered end to end: SIGKILLed daemon, orphaned
`netd` exits on EOF, boot respawns supervision and repushes every live
document, and enforcement plus the write path work immediately after.

## Residuals and handoff

`docs/limitations.md` carries the N1 envelope: no SNI/URL/lists/feeds/
learn/CA/governance, empty DoH sets in default-allow, untested positive
v6 path, legacy-backend ingress gap, monitor keeps hardcoded protections,
pre-existing old-model flush staleness, slow post-SIGKILL stops (stop
converges on retry), and outstanding external review plus 24h soak.

Branch: `feat/netpolicy`. Gates: `cargo fmt`, `cargo clippy --workspace
--all-targets -- -D warnings`, `cargo test --workspace`, and the
privileged E2E above.
