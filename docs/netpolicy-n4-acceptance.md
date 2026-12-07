# N4 acceptance: URL enforcement with selective TLS interception

N4 judges HTTP requests by URL and method (T4), terminates TLS for
https-URL hosts to filter the decrypted plane, verifies upstream
origins, and provisions trust to clients.

## Deliverables (N4-A–N4-G)

- **N4-A**: per-request T4 filtering on framed keep-alive plaintext
  relay (lengths, bare chunked, interim/empty rules, 101 handoff,
  close/EOF termination); smuggling shapes fail closed; hostless
  requests judge the destination IP.
- **N4-A fix**: L7 steering (URL-bearing policies also redirect
  statically-allowed CIDRs so direct-IP dials reach the proxy) and
  T4 URL scoping (covered hosts judge against the URL projection,
  so connection-level legs cannot grant uncovered paths). The
  original N4-A E2E green was a stale-binary artifact; this fix
  carries the first genuine green of the URL phase.
- **N4-B**: `enclave-ca` crate (one ECDSA CA per state dir, exact-SAN
  30-day leaves, wildcard refusal) ensured at daemon boot.
- **N4-C**: selective interception for https-URL hosts minus
  `no_intercept` exclusions; transport-agnostic pump legs; musl
  `tlsprobe` client for the fixture rootfs. The peeked flight
  processes before the first socket read (complete_io reads first).
- **N4-D**: verified upstream origination (full handshake, native
  plus additive roots, SNI name check, h1-only both legs);
  certificate rejections classify to `UpstreamCertInvalid` and deny.
- **N4-E**: trust provisioning via `GET /v1/network/ca` (PEM plus
  SHA-256 fingerprint) and `network ca show`; the E2E provisions
  through the API.
- **N4-F**: regenerated schemars surfaces (TlsPolicy block,
  profiles/categories stragglers, report expiry); `show` surfaces
  the stored tls policy; exclusion validation pinned.
- **N4-G**: adversarial acceptance (leaf-cache hard cap, ALPN
  mismatch fail-closed, wrong-CA client close, absolute-form
  over TLS).

## Exit criteria and evidence

- `cargo fmt`, `cargo clippy --workspace --all-targets -- -D
  warnings`, and `cargo test --workspace` green at every commit.
- The privileged `netpolicy` E2E suite proves live: allow/deny by
  path with pipelined split verdicts and T4 records (gen 12);
  intercepted allow/deny/pipelined pair with origin-transcript
  silence and T4 https records (gen 13); foreign-upstream
  fail-closed with `UpstreamCertInvalid` (gen 13); wrong-CA close
  with a T3 deny (gen 13); opaque splice for excluded hosts
  (gen 14).
- Trust provisions end to end: the suite fetches the CA over the
  API, installs it in the workspace, and the intercepted probes
  that follow verify against it.

## Residuals and handoff

- Trust pull is operator-driven (API/CLI fetch); nothing injects
  the CA into workspaces automatically.
- Custom `tls_ports` beyond 80/443 stay host-dropped to local
  destinations (the bridge hole covers the web ports); the
  limitation predates N4 and still stands.
- Same-generation pushes carry microsecond-apart channel
  resolutions (pre-existing).
- The `openapi.json` regen drops 28 live operations (pre-existing
  generator drift, unrelated to this surface); its regen stays
  uncommitted. `check-schemas` cannot pass until that generator
  is repaired.
- External adversarial review and a 24h soak remain outstanding;
  N6 runs a bounded soak instead.
