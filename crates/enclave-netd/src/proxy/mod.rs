//! Transparent TCP proxy (T3): SNI and HTTP Host enforcement by splice.
//!
//! Workspace 80/443 traffic REDIRECTs here when the policy is `sni` level
//! or above, one listener bound inside each workspace netns. Each
//! REDIRECTed connection is answered in four steps: recover the original
//! destination (`SO_ORIGINAL_DST`), peek the first bytes (TLS ClientHello
//! or HTTP request line), decide by SNI/Host against the workspace
//! policy, and either splice upstream or answer the denial. Splicing
//! preserves end-to-end TLS; only interception terminates it.
//!
//! Direct dials to the same listener are explicit mode (opt-in via
//! `tls.explicit_proxy`): CONNECT tunnels and absolute/origin-form
//! requests name their own destination, resolve it through the
//! enforcer in-process under the workspace's identity (so the real
//! T2 decides and grants), and dial with the same T1 gating.
//! Explicit is
//! always in addition to transparent interception, never instead of
//! it; with the knob off, direct dials refuse, and CONNECT to the
//! transparent path is rejected.
//!
//! The listener lives in the workspace netns because conntrack is
//! per-netns: a cross-namespace DNAT would blind `SO_ORIGINAL_DST` to
//! the real destination. For the same reason the upstream dial leaves
//! from the workspace's own netns (pinned at push time), so T1 still
//! gates the upstream leg: a spoofed SNI to an unlisted IP dies there
//! even without the consistency check. The dial carries the upstream
//! mark so the T3 REDIRECT rules skip it instead of looping it back
//! in. Dials and binds run in the daemon (which passes the finished
//! sockets over the fd channel): this process holds no privilege to
//! join namespaces or mark sockets.
//!
//! In monitor/learn the proxy splices everything and records `would_deny`
//! for what enforce mode would have refused, including malformed input:
//! observation must not break connectivity.

mod explicit;
mod filter;
mod outcome;
mod shared;
mod tls;
mod transparent;
mod types;

pub use types::{Proxy, PROXY_PORT};

#[cfg(test)]
mod tests;
