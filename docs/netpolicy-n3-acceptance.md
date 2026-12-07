# N3 acceptance: domain-aware lists, feeds, and learning

Phase N3 adds list-driven enforcement to the policy model: list
formats with a compiled matcher, a versioned store synced into
`netd`, feed updates with trust and guards, built-in DoH protection,
operator CRUD, learn aggregation, rule expiry, and named profiles.
This note records what was built, where each behavior is proven, and
what N3 explicitly leaves for later.

## Deliverables (N3-A–N3-H)

| ID | Deliverable | Where |
|---|---|---|
| N3-A | List formats and parsers (plain, hosts, wildcard, adblock, RPZ, URL, CIDR, JSON) with categories, duplicates, and strict mode | `crates/enclave-netpolicy/src/lists/parse.rs` |
| N3-B | Compiled matcher (suffix tables, CIDR indexes, URL hosts) plus the versioned snapshot format | `lists/matcher.rs`, `lists/snapshot.rs` |
| N3-C | Versioned store, snapshot sync with install acks, live DNS/packet/SNI enforcement with answer-time re-attribution | `src/network/lists.rs`, `src/network/netd.rs`, `crates/enclave-netd/src/enforce/` |
| N3-D | Feed manager: etag/304 fetch, minisign/digest trust, shrink and growth guards, per-list locks, jittered scheduler, channel exact-rewrite with consumer re-push | `src/network/feeds.rs` |
| N3-E | Built-in DoH lists with static T1 install and dynamic answer feeding (CNAME-chain aware), fail-closed on refused feeds | `src/network/builtin/`, `NetdToDaemon::InsertDoh` |
| N3-F | Custom list CRUD with incremental entries, channel moves, reference delete guards, HTTP/CLI surfaces | `src/daemon/api/network/`, `src/commands/network/` (`network lists`) |
| N3-G | Learn aggregation over the decision log with show and candidate generation (names, list text, rules) | `src/network/learn.rs`, `network learn` |
| N3-H | Rule expiry enforcement (engine, nft, diagnostics, effective view) and named list profiles with store-side expansion | `Rule::is_live`, `src/network/profiles.rs` |

Key design points proven live in-session: channels resolve
daemon-side to exact pins at every apply (netd only ever sees exact
versions); consumer re-pushes re-resolve so feed and channel moves
take effect without a manual apply; pushes serialize behind a
generation gate with one fresh-collect retry (stale losers refuse
instead of regressing the table); applies re-resolve just before the
push with fallback to start-time pins (failing after the kernel
updated would split-brain T1 and netd); DoH answers feed fixed T1
sets with the same gating as policy insertions; list sets stay
index-addressed so channel moves never touch the kernel ruleset.

## Exit criteria and evidence

Proven by the hermetic privileged E2E
(`tests/integration/netpolicy/ (per-area files)`) plus unit/harness pins:

- **List enforcement live**: allow and deny lists gate resolution
  and packets end to end with `list` decision records; handshake
  sync installs snapshots before the push that needs them.
- **Feeds**: signed updates move channels and take effect; poison
  (stale signature), shrink-below-floor, and off-policy redirects
  keep last-good with errors; per-list locks serialize scheduler
  and manual refreshes.
- **DoH**: static networks install at apply; direct and
  CNAME-cloaked endpoint answers feed the doh sets; :443 drops hold
  even when the policy allows the name (deny-counter proof); the
  feed survives the crash repush.
- **CRUD**: versions stage without moving channels; incremental
  entries merge from latest source; channel moves re-push at once;
  referenced lists, channel targets, pins, and built-ins refuse
  deletion with consumers named; prunes spare pins as well as
  channel targets.
- **Learn**: per-workspace aggregates carry verdicts, T3-only ports,
  sightings, and sample IPs; generation filters by verdict and
  minimum hits into names, pipeable text, and slugged rules.
- **Expiry**: lapsed allows deny and lapsed denies stop blocking in
  the engine, the name gate, and nft (indices compact); compile
  warns `rule-expired` and the effective view flags lapses.
- **Profiles**: unknown profiles fail writes closed; expansion
  orders explicit lists first, then profiles; replacing a profile
  fully re-applies consumers; offline tools reject unexpanded
  profiles loudly.
- **Push ordering**: the generation gate refuses stale pushes under
  one guard (gate-then-control lock order, matching the pump), and
  the repush path retries once on a fresh collect.

Also covered: entry-level `expires_at` in the matcher (build-time
and query-time), JSON-sniffed legacy formats, feed trust pitched at
minisign-or-digest with TLS as the floor, empty-feed and oversize
rejection, builtin seed idempotence with channel repair, traversal
guards on every list/profile path parameter, and N1/N2's crash,
adversarial, and CLI phases intact.

## Residuals and handoff

`docs/limitations.md` carries the N3 envelope additions: no URL
enforcement (N4), no layering/ceilings/administration (N5);
built-in DoH content evolves with the binary (no feed attached);
manual versions on feed-backed lists stand until the next accepted
refresh supersedes them; expiry evaluates per stage (engine, nft,
insertion mapping each read the clock once); same-generation pushes
carry microsecond-apart resolutions (a channel move landing between
two concurrent same-generation pushes resolves on the next event);
profiles are daemon-store references, so portable files
(enclavefiles, templates) and offline commands reject them.
External adversarial review and a 24h soak remain outstanding.
