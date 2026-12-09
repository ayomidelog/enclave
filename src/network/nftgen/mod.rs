//! nft ruleset generator for new-model network policy.
//!
//! [`ruleset`] renders one workspace's compiled policy as an atomic
//! `nft -f` script: per-workspace table, DNS-fed dynamic sets, per-rule
//! static CIDR sets, hardcoded protections beneath everything, the port-53
//! redirect to `netd`, and DoT/QUIC drops. [`apply`] installs it with one
//! transaction — a bad ruleset is rejected whole and the old one keeps
//! enforcing — and failures carry `NETWORK_POLICY_APPLY_FAILED`.
//!
//! Two deliberate deviations from the original design sketches, each verified live:
//!
//! - Sets are per rule (`allowed_v4_{i}`), not shared. A shared set cannot
//!   carry per-rule port qualifiers: two domain allows on different ports
//!   would cross-admit through each other's transport rules. The daemon
//!   maps `netd`'s rule attribution to the rule's sets on insertion.
//! - The port-53 redirect is a `dnat` in a dedicated nat chain, not a
//!   `redirect` in the filter chain: nft verdicts `redirect`/`dnat` are
//!   only valid in nat chains, and `REDIRECT` would loop to the netns
//!   localhost where nothing listens. DNAT to the bridge's `netd` address
//!   reaches the host-ns resolver from every workspace.
//!
//! Every novel syntax in the output (`meta l4proto`, `dnat ip to`, set
//! literals, `reject with tcp reset`, fragment guards) was probed live
//! against nftables 1.0.9 while writing this module.
//!
//! The loopback accept precedes the hardcoded drops on purpose: 127/8 in
//! the workspace netns is the workspace's own loopback, not the host's,
//! so it stays reachable. The static 127/8 drop below it is not dead
//! weight either: a workspace root that reroutes loopback out the veth
//! meets it there.

use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use enclave_netpolicy::policy::{DefaultAction, Layer, Mode, Policy, QuicMode};
use enclave_netpolicy::rule::{Action, EnforcementLevel, Protocol, Rule};

use super::nft::{ALLOW_TAG, DENY_TAG, TABLE};
use crate::hostcmd::HostCommand;

/// Chain carrying the port-53 redirect. nat chains take no policy.
mod dstnat;
mod filter;
mod footprint;
mod ids;
mod legacy;
mod script;
mod sets;

pub(super) use dstnat::{render_dstnat, t3_active};
pub(super) use filter::render_filter;
pub(super) use footprint::{dynamic_set, footprints, ordered_rules};
pub use ids::{insertion_sets, list_ids_in_order, list_insertion_sets, rule_ids_in_order};
pub use legacy::legacy_fallback;
pub use script::{apply, digest, ruleset};
pub(super) use sets::{hardcoded_cidrs, minimal_cover, render_sets, static_set};

pub const DSTNAT_CHAIN: &str = "enclave_dstnat";
/// Chain carrying the filter verdicts (shared with the legacy backend:
/// only one ruleset is installed at a time).
pub const EGRESS_CHAIN: &str = "enclave_out";
/// Dynamic-set size backstop per rule; the daemon enforces the
/// per-workspace cap across sets, so this only bounds one runaway rule.
const DYNAMIC_SET_SIZE: usize = 65_536;
/// DoH set capacity: dozens of static networks plus resolved endpoint
/// addresses, several orders past any legitimate answer count.
const DOH_SET_SIZE: usize = 4096;

/// What the generator needs beyond the compiled policy.
pub struct GenInput<'a> {
    pub policy: &'a Policy,
    /// Bridge address `netd` serves DNS on (10.200.0.2).
    pub netd_ip: Ipv4Addr,
    /// Whether the workspace has IPv6 egress. Without it, v6 drops early
    /// and `netd` suppresses AAAA answers to match.
    pub ipv6_egress: bool,
    /// Daemon config: loopback reachable despite hardcoded protections.
    pub host_local_allowed: bool,
}

/// One rule's T1 footprint: which sets it needs and which transport
/// qualifies them. `None` transport means the rule matches no real packet
/// at T1 (a deny whose only port-bearing branch is ICMP: the engine never
/// fires it either, since ICMP carries no ports to know).
pub(crate) struct RuleFootprint {
    pub(crate) index: usize,
    pub(crate) action: Action,
    /// Dynamic (DNS-fed) set index when the rule names domains or urls.
    pub(crate) dynamic: Option<usize>,
    /// Static CIDRs split by family.
    pub(crate) static_v4: Vec<String>,
    pub(crate) static_v6: Vec<String>,
    pub(crate) transports: Vec<String>,
    /// Whether the rule names ports. Only port-naming allows render
    /// above the protocol drops; a portless allow must not preempt
    /// DoT/QUIC/DoH handling it never mentioned.
    pub(crate) names_ports: bool,
}

#[cfg(test)]
#[path = "../../../tests/src/network/nftgen/mod.rs"]
mod tests;
