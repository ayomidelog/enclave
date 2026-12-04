//! nft ruleset generator for new-model network policy (PRD 10, N1.2/N1.4).
//!
//! [`ruleset`] renders one workspace's compiled policy as an atomic
//! `nft -f` script: per-workspace table, DNS-fed dynamic sets, per-rule
//! static CIDR sets, hardcoded protections beneath everything, the port-53
//! redirect to `netd`, and DoT/QUIC drops. [`apply`] installs it with one
//! transaction — a bad ruleset is rejected whole and the old one keeps
//! enforcing — and failures carry `NETWORK_POLICY_APPLY_FAILED`.
//!
//! Two deliberate deviations from the PRD's sketches, each verified live:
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
use enclave_netpolicy::rule::{Action, Protocol, Rule};

use super::nft::{ALLOW_TAG, DENY_TAG, TABLE};
use crate::hostcmd::HostCommand;

/// Chain carrying the port-53 redirect. nat chains take no policy.
pub const DSTNAT_CHAIN: &str = "enclave_dstnat";
/// Chain carrying the filter verdicts (shared with the legacy backend:
/// only one ruleset is installed at a time).
pub const EGRESS_CHAIN: &str = "enclave_out";
/// Dynamic-set size backstop per rule; the daemon enforces the
/// per-workspace cap across sets, so this only bounds one runaway rule.
const DYNAMIC_SET_SIZE: usize = 65_536;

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
struct RuleFootprint {
    index: usize,
    action: Action,
    /// Dynamic (DNS-fed) set index when the rule names domains or urls.
    dynamic: Option<usize>,
    /// Static CIDRs split by family.
    static_v4: Vec<String>,
    static_v6: Vec<String>,
    transports: Vec<String>,
}

/// Render the atomic replacement script for `nft -f`.
///
/// Deny rules render before allow rules in every layer, mirroring the
/// engine's deny-anywhere-first order; within an action, rules render in
/// layer authority then document order. Domain and URL matchers enter as
/// DNS-fed dynamic sets (nothing to match by address at T1); CIDR
/// matchers enter as static interval sets.
pub fn ruleset(input: &GenInput<'_>) -> String {
    let policy = input.policy;
    let footprints = footprints(policy);
    let mut script = format!("flush table inet {TABLE}\ntable inet {TABLE} {{\n");
    render_sets(&mut script, &footprints, input);
    render_dstnat(&mut script, input);
    render_filter(&mut script, &footprints, input);
    script.push_str("}\n");
    script
}

/// The content digest recorded at apply and re-verified by the reconciler.
pub fn digest(script: &str) -> String {
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(script.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Install a generated ruleset inside the workspace netns, replacing the
/// table atomically. The kernel applies the file transactionally: on any
/// error the old ruleset is untouched and the caller reports
/// `NETWORK_POLICY_APPLY_FAILED` with the nft diagnostic.
pub fn apply(pid: u32, script: &str) -> Result<()> {
    HostCommand::new("nft")
        .args(["add", "table", "inet", TABLE])
        .netns(pid)
        .run_checked()
        .context("failed to create the workspace nft table")?;
    let output = HostCommand::new("nft")
        .args(["-f", "-"])
        .netns(pid)
        .stdin(script.as_bytes().to_vec())
        .run()
        .context("failed to apply the workspace nft ruleset")?;
    if !output.success() {
        return Err(crate::error::coded_detailed(
            crate::error::ErrorCode::NetworkPolicyApplyFailed,
            format!(
                "nft -f failed for workspace network policy ({}): {}",
                output.status,
                output.stderr_text().trim()
            ),
            serde_json::json!({ "pid": pid }),
        ));
    }
    Ok(())
}

/// Collect every rule's T1 footprint in render order: denies first across
/// all layers, then allows. Rules that match nothing at T1 (pure domain
/// denies, URL denies, port-qualified ICMP denies) are skipped: the engine
/// does not fire them at T1 either, so rendering nothing mirrors it.
fn footprints(policy: &Policy) -> Vec<RuleFootprint> {
    let mut ordered = Vec::new();
    for action in [Action::Deny, Action::Allow] {
        for layer in [
            Layer::System,
            Layer::Project,
            Layer::Template,
            Layer::Workspace,
        ] {
            let Some(layer_policy) = policy.layers.get(&layer) else {
                continue;
            };
            for rule in &layer_policy.rules {
                if rule.action == action {
                    ordered.push(rule);
                }
            }
        }
    }
    let mut footprints = Vec::new();
    for (index, rule) in ordered.iter().enumerate() {
        if let Some(footprint) = footprint(index, rule) {
            footprints.push(footprint);
        }
    }
    footprints
}

fn footprint(index: usize, rule: &Rule) -> Option<RuleFootprint> {
    let wants_dynamic = !rule.domains.is_empty() || !rule.urls.is_empty();
    let mut static_v4 = Vec::new();
    let mut static_v6 = Vec::new();
    for cidr in minimal_cover(&rule.cidrs) {
        if cidr.is_ipv6() {
            static_v6.push(cidr.as_cidr());
        } else {
            static_v4.push(cidr.as_cidr());
        }
    }
    static_v4.sort();
    static_v6.sort();
    // A deny with no CIDRs matches names or URLs only: T2/T3 enforce it,
    // and T1 has nothing to match. An allow always renders: even a
    // URL-only rule needs DNS-fed reachability for its hosts.
    if rule.action == Action::Deny && static_v4.is_empty() && static_v6.is_empty() {
        return None;
    }
    let transports = transports(rule)?;
    Some(RuleFootprint {
        index,
        action: rule.action,
        dynamic: wants_dynamic.then_some(index),
        static_v4,
        static_v6,
        transports,
    })
}

/// The nft transport matches for a rule, mirroring the engine's qualifier
/// semantics: empty ports plus an Any protocol is no constraint; ports
/// without a protocol match TCP and UDP; an explicit protocol wins; a
/// urls-only rule without a protocol is TCP (the engine's URL default),
/// while any domain or CIDR matcher widens it back to Any.
fn transports(rule: &Rule) -> Option<Vec<String>> {
    let protocol = rule.protocol.unwrap_or(if has_non_url_matchers(rule) {
        Protocol::Any
    } else {
        Protocol::Tcp
    });
    if rule.ports.is_empty() {
        return match protocol {
            Protocol::Any => Some(vec![String::new()]),
            Protocol::Tcp => Some(vec!["meta l4proto tcp".to_string()]),
            Protocol::Udp => Some(vec!["meta l4proto udp".to_string()]),
            Protocol::Icmp => Some(vec!["meta l4proto { icmp, ipv6-icmp }".to_string()]),
        };
    }
    let ports = port_list(rule);
    match protocol {
        Protocol::Any => Some(vec![
            format!("tcp dport {ports}"),
            format!("udp dport {ports}"),
        ]),
        Protocol::Tcp => Some(vec![format!("tcp dport {ports}")]),
        Protocol::Udp => Some(vec![format!("udp dport {ports}")]),
        // Ports never match ICMP (no ports on the wire): allows admit the
        // protocol, denies fire on nothing — exactly the engine's split.
        Protocol::Icmp if rule.action == Action::Allow => {
            Some(vec!["meta l4proto { icmp, ipv6-icmp }".to_string()])
        }
        Protocol::Icmp => None,
    }
}

fn has_non_url_matchers(rule: &Rule) -> bool {
    !rule.domains.is_empty() || !rule.cidrs.is_empty()
}

fn port_list(rule: &Rule) -> String {
    let mut parts: Vec<String> = rule
        .ports
        .iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}-{}", range.start, range.end)
            }
        })
        .collect();
    parts.sort();
    parts.dedup();
    if parts.len() == 1 {
        parts.into_iter().next().expect("one port")
    } else {
        format!("{{ {} }}", parts.join(", "))
    }
}

fn dynamic_set(family: &str, index: usize) -> String {
    format!("allowed_{family}_{index}")
}

fn static_set(action: Action, family: &str, index: usize) -> String {
    let side = match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
    };
    format!("static_{side}_{family}_{index}")
}

fn render_sets(script: &mut String, footprints: &[RuleFootprint], input: &GenInput<'_>) {
    // Monitor and learn observe without enforcing: no per-rule verdicts,
    // so no per-rule sets (`netd` skips insertion to match). The
    // hardcoded and DoH sets stay as the stable skeleton.
    let footprints: &[RuleFootprint] = if input.policy.mode == Mode::Enforce {
        footprints
    } else {
        &[]
    };
    for footprint in footprints {
        if footprint.dynamic.is_some() {
            for family in ["v4", "v6"] {
                script.push_str(&format!(
                    "\tset {} {{\n\t\ttype {};\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n",
                    dynamic_set(family, footprint.index),
                    if family == "v4" { "ipv4_addr" } else { "ipv6_addr" },
                ));
            }
        }
        for (family, cidrs) in [("v4", &footprint.static_v4), ("v6", &footprint.static_v6)] {
            if cidrs.is_empty() {
                continue;
            }
            let addr = if family == "v4" {
                "ipv4_addr"
            } else {
                "ipv6_addr"
            };
            script.push_str(&format!(
                "\tset {} {{\n\t\ttype {addr};\n\t\tflags interval;\n\t\telements = {{ {} }};\n\t}}\n",
                static_set(footprint.action, family, footprint.index),
                cidrs.join(", "),
            ));
        }
    }
    // Hardcoded protections beneath policy (mirrors the engine's builtins
    // exactly: metadata, link-local, and loopback unless allowed).
    let (deny_v4, deny_v6) = hardcoded_cidrs(input.host_local_allowed);
    script.push_str(&format!(
        "\tset static_deny_v4 {{\n\t\ttype ipv4_addr;\n\t\tflags interval;\n\t\telements = {{ {} }};\n\t}}\n",
        deny_v4.join(", "),
    ));
    script.push_str(&format!(
        "\tset static_deny_v6 {{\n\t\ttype ipv6_addr;\n\t\tflags interval;\n\t\telements = {{ {} }};\n\t}}\n",
        deny_v6.join(", "),
    ));
    // DoH endpoints, fed by the built-in list from N3; the drop rules
    // below already reference these sets, so N3 only fills them.
    script.push_str("\tset doh_v4 {\n\t\ttype ipv4_addr;\n\t\tflags interval;\n\t}\n");
    script.push_str("\tset doh_v6 {\n\t\ttype ipv6_addr;\n\t\tflags interval;\n\t}\n");
}

/// The hardcoded ranges, matching `decide::builtin_deny` exactly: cloud
/// metadata, link-local v4/v6, and loopback v4/v6 unless the daemon
/// allows host-local. The cloud metadata /32 sits inside link-local, and
/// interval sets reject overlaps, so link-local alone carries it.
fn hardcoded_cidrs(host_local_allowed: bool) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut v4 = vec!["100.100.100.200/32", "169.254.0.0/16"];
    let mut v6 = vec!["fd00:ec2::fe/128", "fe80::/10"];
    if !host_local_allowed {
        v4.push("127.0.0.0/8");
        v6.push("::1/128");
    }
    (v4, v6)
}

/// Drop duplicate and covered networks: interval sets reject overlaps,
/// and a covered network matches nothing its cover does not.
fn minimal_cover(
    cidrs: &[enclave_netpolicy::cidr::CidrRule],
) -> Vec<&enclave_netpolicy::cidr::CidrRule> {
    let mut kept: Vec<&enclave_netpolicy::cidr::CidrRule> = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        if kept.iter().any(|held| *held == cidr) {
            continue;
        }
        if kept.iter().any(|held| held.covers(cidr)) {
            continue;
        }
        kept.retain(|held| !cidr.covers(held));
        kept.push(cidr);
    }
    kept
}

fn render_dstnat(script: &mut String, input: &GenInput<'_>) {
    script.push_str(&format!(
        "\tchain {DSTNAT_CHAIN} {{\n\t\ttype nat hook output priority dstnat;\n\
         \t\tudp dport 53 counter dnat ip to {}:53 comment \"enclave-dns\"\n\
         \t\ttcp dport 53 counter dnat ip to {}:53 comment \"enclave-dns\"\n\t}}\n",
        input.netd_ip, input.netd_ip,
    ));
}

fn render_filter(script: &mut String, footprints: &[RuleFootprint], input: &GenInput<'_>) {
    let policy = input.policy;
    let enforcing = policy.mode == Mode::Enforce;
    let chain_policy = match (enforcing, policy.effective_default()) {
        (true, DefaultAction::Deny) => "drop",
        _ => "accept",
    };
    script.push_str(&format!(
        "\tchain out {{\n\t\ttype filter hook output priority 0; policy {chain_policy};\n\t\tjump {EGRESS_CHAIN}\n\t}}\n"
    ));
    script.push_str(&format!("\tchain {EGRESS_CHAIN} {{\n"));
    script.push_str(&format!(
        "\t\toifname \"lo\" counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tct state established,related counter accept comment \"{ALLOW_TAG}\"\n"
    ));
    if !input.ipv6_egress {
        script.push_str(&format!(
            "\t\tmeta nfproto ipv6 counter drop comment \"{DENY_TAG}\"\n"
        ));
    } else {
        // ICMPv6 errors and neighbor discovery keep v6 working; echo and
        // the rest stay under policy control.
        script.push_str(&format!(
            "\t\ticmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect }} counter accept comment \"{ALLOW_TAG}\"\n"
        ));
    }
    // Tiny non-first fragments: local stacks never emit them, and overlap
    // games hide headers from the matches below. (IPv6 output is either
    // dropped wholesale above or trusted to the stack's reassembly.)
    script.push_str(&format!(
        "\t\tip frag-off & 0x1fff != 0 ip length < 68 counter drop comment \"{DENY_TAG}\"\n"
    ));
    script.push_str(&format!(
        "\t\tct state invalid counter drop comment \"{DENY_TAG}\"\n\
         \t\tip daddr @static_deny_v4 counter drop comment \"{DENY_TAG}\"\n\
         \t\tip6 daddr @static_deny_v6 counter drop comment \"{DENY_TAG}\"\n"
    ));
    // The redirected resolver traffic: after DNAT every port-53 packet
    // aims at `netd`, and it must be accepted before the default verdict.
    script.push_str(&format!(
        "\t\tip daddr {} udp dport 53 counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tip daddr {} tcp dport 53 counter accept comment \"{ALLOW_TAG}\"\n",
        input.netd_ip, input.netd_ip,
    ));
    if enforcing {
        for footprint in footprints {
            render_footprint(script, footprint);
        }
        // Protocol drops sit after the allows so an explicit rule for the
        // port still wins; the default verdict below catches the rest.
        script.push_str(&format!(
            "\t\ttcp dport 853 counter drop comment \"{DENY_TAG}\"\n"
        ));
        if policy.quic.mode == QuicMode::Block {
            script.push_str(&format!(
                "\t\tudp dport 443 counter drop comment \"{DENY_TAG}\"\n"
            ));
        }
        script.push_str(&format!(
            "\t\tip daddr @doh_v4 tcp dport 443 counter drop comment \"{DENY_TAG}\"\n\
             \t\tip6 daddr @doh_v6 tcp dport 443 counter drop comment \"{DENY_TAG}\"\n"
        ));
    }
    match (enforcing, policy.effective_default()) {
        (true, DefaultAction::Deny) => {
            if policy.response.tcp == enclave_netpolicy::policy::TcpResponse::Reset {
                script.push_str(&format!(
                    "\t\tmeta l4proto tcp counter reject with tcp reset comment \"{DENY_TAG}\"\n"
                ));
            }
            script.push_str(&format!("\t\tcounter drop comment \"{DENY_TAG}\"\n"));
        }
        _ => {
            script.push_str(&format!("\t\tcounter accept comment \"{ALLOW_TAG}\"\n"));
        }
    }
    script.push_str("\t}\n");
}

/// One rule's verdict lines: its dynamic sets and static sets under each
/// transport it carries. v4 and v6 render together so a domain's two
/// families admit atomically.
fn render_footprint(script: &mut String, footprint: &RuleFootprint) {
    let (verdict, tag) = match footprint.action {
        Action::Allow => ("accept", ALLOW_TAG),
        Action::Deny => ("drop", DENY_TAG),
    };
    let mut matches = Vec::new();
    if let Some(index) = footprint.dynamic {
        matches.push(format!("ip daddr @{}", dynamic_set("v4", index)));
        matches.push(format!("ip6 daddr @{}", dynamic_set("v6", index)));
    }
    for family in ["v4", "v6"] {
        let cidrs = if family == "v4" {
            &footprint.static_v4
        } else {
            &footprint.static_v6
        };
        if cidrs.is_empty() {
            continue;
        }
        let addr = if family == "v4" { "ip" } else { "ip6" };
        matches.push(format!(
            "{addr} daddr @{}",
            static_set(footprint.action, family, footprint.index)
        ));
    }
    for addr_match in &matches {
        for transport in &footprint.transports {
            script.push_str(&format!(
                "\t\t{addr_match}{} counter {verdict} comment \"{tag}\"\n",
                padded(transport)
            ));
        }
    }
}

fn padded(fragment: &str) -> String {
    if fragment.is_empty() {
        String::new()
    } else {
        format!(" {fragment}")
    }
}

#[cfg(test)]
#[path = "../../tests/src/network/nftgen.rs"]
mod tests;
