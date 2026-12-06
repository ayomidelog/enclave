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
struct RuleFootprint {
    index: usize,
    action: Action,
    /// Dynamic (DNS-fed) set index when the rule names domains or urls.
    dynamic: Option<usize>,
    /// Static CIDRs split by family.
    static_v4: Vec<String>,
    static_v6: Vec<String>,
    transports: Vec<String>,
    /// Whether the rule names ports. Only port-naming allows render
    /// above the protocol drops; a portless allow must not preempt
    /// DoT/QUIC/DoH handling it never mentioned.
    names_ports: bool,
}

/// Render the atomic replacement script for `nft -f`.
///
/// Deny rules render before allow rules in every layer, mirroring the
/// engine's deny-anywhere-first order; within an action, rules render in
/// layer authority then document order. Domain and URL matchers enter as
/// DNS-fed dynamic sets (nothing to match by address at T1); CIDR
/// matchers enter as static interval sets.
///
/// The script opens with `destroy`, not `flush`: `flush table` keeps set
/// definitions *and their elements*, so a removed rule's sets would
/// linger and a later rule reusing the index would inherit its
/// addresses. `destroy` drops everything; `-f` stays atomic either way,
/// and destroying a missing table succeeds, so first applies need no
/// pre-creation.
pub fn ruleset(input: &GenInput<'_>) -> String {
    let policy = input.policy;
    let footprints = footprints(policy);
    let list_sets = list_ids_in_order(policy).len();
    let mut script = format!("destroy table inet {TABLE}\ntable inet {TABLE} {{\n");
    render_sets(&mut script, &footprints, list_sets, input);
    render_dstnat(&mut script, &footprints, list_sets, input);
    render_filter(&mut script, &footprints, list_sets, input);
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
    let mut footprints = Vec::new();
    for (index, rule) in ordered_rules(policy).iter().enumerate() {
        if let Some(footprint) = footprint(index, rule) {
            footprints.push(footprint);
        }
    }
    footprints
}

/// Every live rule in render order: denies first across all layers,
/// then allows; within an action, layer authority then document order.
/// Expired rules vanish here, so the kernel and the insertion mapping
/// (which both walk this) agree with the engine: a lapsed rule has no
/// footprint, no sets, and no index. Indices shift when a sibling
/// expires, but every consumer re-derives them from the same render.
fn ordered_rules(policy: &Policy) -> Vec<&Rule> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(u64::MAX);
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
                if rule.action == action && rule.is_live(now) {
                    ordered.push(rule);
                }
            }
        }
    }
    ordered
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
    let names_ports = !rule.ports.is_empty();
    Some(RuleFootprint {
        index,
        action: rule.action,
        dynamic: wants_dynamic.then_some(index),
        static_v4,
        static_v6,
        transports,
        names_ports,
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

/// Rule ids in generator order (denies first across layers). The insertion
/// gate maps `netd`'s rule attribution to per-rule sets through this:
/// position `i` feeds `allowed_v4_{i}`/`allowed_v6_{i}`. Includes rules
/// with no T1 footprint; their indices simply never receive insertions.
pub fn rule_ids_in_order(policy: &Policy) -> Vec<String> {
    ordered_rules(policy)
        .iter()
        .map(|rule| rule.id.clone())
        .collect()
}

/// The dynamic sets one insertion lands in: the rule's per-rule sets, or
/// the shared default sets when the decision came from the default.
pub fn insertion_sets(rule_index: Option<usize>) -> (String, String) {
    match rule_index {
        Some(index) => (dynamic_set("v4", index), dynamic_set("v6", index)),
        None => ("allowed_v4".to_string(), "allowed_v6".to_string()),
    }
}

/// Every allow-list reference in render order (layer authority then
/// document order), as `list:<reference>` strings matching the
/// decision terminal. Deny lists admit nothing, so they need no sets.
/// The generator and the insertion mapping both walk this, so indices
/// agree exactly like `ordered_rules`.
pub fn list_ids_in_order(policy: &Policy) -> Vec<String> {
    let mut ids = Vec::new();
    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        for list in &layer_policy.lists {
            if list.action == Action::Allow {
                ids.push(format!("list:{}", list.reference));
            }
        }
    }
    ids
}

/// The dynamic sets one list admission lands in, per allow-list index.
pub fn list_insertion_sets(index: usize) -> (String, String) {
    (format!("list_v4_{index}"), format!("list_v6_{index}"))
}

/// Translate a CIDRs-only policy for hosts without nft, where
/// the old iptables backend enforces it. Anything richer — domains, urls,
/// port ranges, icmp — fails loud with `NETWORK_POLICY_UNSUPPORTED`
/// instead of silently weakening. Honest degradations, each documented:
/// DNS stays plain (CIDR rules need no resolver, and legacy backends
/// cannot redirect port 53); v6 CIDRs are skipped (workspaces are
/// v4-only, so no v6 packet exists to match); TCP denials drop where nft
/// would reset.
pub fn legacy_fallback(
    policy: &Policy,
    host_local_allowed: bool,
) -> Result<super::policy::WorkspaceNetworkPolicy> {
    use super::policy::{EgressAction, EgressRule, PolicyDefault};
    // Hardcoded protections first (beneath policy), mirroring the nft
    // static_deny sets; the v4 list only, for the v4-only backend.
    let (hardcoded_v4, _) = hardcoded_cidrs(host_local_allowed);
    let mut egress = vec![EgressRule {
        action: EgressAction::Deny,
        to: hardcoded_v4.iter().map(ToString::to_string).collect(),
        ports: Vec::new(),
        protocol: None,
    }];
    // Monitor and learn observe without enforcing: hardcoded only, and
    // the orchestrator pairs this with the monitor resolver. The
    // default below opens to allow to match the nft accept chain.
    let enforcing = policy.mode == Mode::Enforce;
    if !enforcing {
        return Ok(super::policy::WorkspaceNetworkPolicy {
            preset: None,
            default: super::policy::PolicyDefault::Allow,
            egress,
            ingress: Vec::new(),
            dns: super::policy::NetworkDnsPolicy {
                mode: super::policy::DnsMode::Host,
                servers: Vec::new(),
                log_queries: false,
            },
            limits: Default::default(),
        });
    }
    for rule in ordered_rules(policy) {
        if !rule.domains.is_empty() || !rule.urls.is_empty() {
            return Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyUnsupported,
                format!(
                    "rule '{}' needs DNS-fed sets, which require the nft backend",
                    rule.id
                ),
            ));
        }
        if rule.protocol == Some(Protocol::Icmp) {
            return Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyUnsupported,
                format!(
                    "rule '{}' matches icmp, which the legacy backend cannot express",
                    rule.id
                ),
            ));
        }
        let mut ports = Vec::new();
        for range in &rule.ports {
            if range.start != range.end {
                return Err(crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyUnsupported,
                    format!(
                        "rule '{}' uses a port range, which the legacy backend cannot express",
                        rule.id
                    ),
                ));
            }
            ports.push(range.start);
        }
        let action = match rule.action {
            Action::Allow => EgressAction::Allow,
            Action::Deny => EgressAction::Deny,
        };
        // v4 only: a rule with no v4 CIDR is vacuous here, and emitting it
        // with an empty destination would mistranslate to match-all.
        let to: Vec<String> = rule
            .cidrs
            .iter()
            .filter(|cidr| !cidr.is_ipv6())
            .map(|cidr| cidr.as_cidr())
            .collect();
        if to.is_empty() {
            continue;
        }
        match rule.protocol {
            None | Some(Protocol::Any) if ports.is_empty() => egress.push(EgressRule {
                action,
                to,
                ports: Vec::new(),
                protocol: None,
            }),
            None | Some(Protocol::Any) => {
                for protocol in ["tcp", "udp"] {
                    egress.push(EgressRule {
                        action,
                        to: to.clone(),
                        ports: ports.clone(),
                        protocol: Some(protocol.to_string()),
                    });
                }
            }
            Some(Protocol::Tcp) => egress.push(EgressRule {
                action,
                to,
                ports,
                protocol: Some("tcp".to_string()),
            }),
            Some(Protocol::Udp) => egress.push(EgressRule {
                action,
                to,
                ports,
                protocol: Some("udp".to_string()),
            }),
            Some(Protocol::Icmp) => unreachable!("rejected above"),
        }
    }
    // Protocol drops last, so explicit allows win — mirroring the nft
    // order. An empty destination with a port renders as a bare port
    // match, which is exactly a protocol drop.
    egress.push(EgressRule {
        action: EgressAction::Deny,
        to: Vec::new(),
        ports: vec![853],
        protocol: Some("tcp".to_string()),
    });
    if policy.quic.mode == QuicMode::Block {
        egress.push(EgressRule {
            action: EgressAction::Deny,
            to: Vec::new(),
            ports: vec![443],
            protocol: Some("udp".to_string()),
        });
    }
    Ok(super::policy::WorkspaceNetworkPolicy {
        preset: None,
        default: match policy.effective_default() {
            DefaultAction::Allow => PolicyDefault::Allow,
            DefaultAction::Deny => PolicyDefault::Deny,
        },
        egress,
        ingress: Vec::new(),
        dns: super::policy::NetworkDnsPolicy {
            mode: super::policy::DnsMode::Host,
            servers: Vec::new(),
            log_queries: false,
        },
        limits: Default::default(),
    })
}

fn static_set(action: Action, family: &str, index: usize) -> String {
    let side = match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
    };
    format!("static_{side}_{family}_{index}")
}

fn render_sets(
    script: &mut String,
    footprints: &[RuleFootprint],
    list_sets: usize,
    input: &GenInput<'_>,
) {
    // Monitor and learn observe without enforcing: no per-rule verdicts,
    // so no per-rule sets (`netd` skips insertion to match). The
    // hardcoded and DoH sets stay as the stable skeleton.
    let footprints: &[RuleFootprint] = if input.policy.mode == Mode::Enforce {
        footprints
    } else {
        &[]
    };
    let list_sets = if input.policy.mode == Mode::Enforce {
        list_sets
    } else {
        0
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
    // Per-allow-list dynamic sets, indexed like rule sets: list
    // admissions land attributed per reference. Deny lists admit
    // nothing and define no sets.
    for index in 0..list_sets {
        let (set_v4, set_v6) = list_insertion_sets(index);
        script.push_str(&format!(
            "\tset {set_v4} {{\n\t\ttype ipv4_addr;\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n"
        ));
        script.push_str(&format!(
            "\tset {set_v6} {{\n\t\ttype ipv6_addr;\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n"
        ));
    }
    // Shared sets for default-allowed resolutions: decisions from the
    // default carry no rule, so their addresses land here under an
    // unqualified accept. Only default-allow enforcing policies define
    // them; anything else would leave them unreferenced.
    if input.policy.mode == Mode::Enforce
        && input.policy.effective_default() == DefaultAction::Allow
    {
        let (shared_v4, shared_v6) = insertion_sets(None);
        for (set, addr) in [(&shared_v4, "ipv4_addr"), (&shared_v6, "ipv6_addr")] {
            script.push_str(&format!(
                "\tset {set} {{\n\t\ttype {addr};\n\t\tflags timeout;\n\t\tsize {DYNAMIC_SET_SIZE};\n\t}}\n"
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
    // DoH endpoints, fed by the built-ins: static networks
    // install at apply without a timeout (permanent), while resolved
    // endpoint addresses insert with the answer TTL. Both share the
    // interval flag for CIDR elements and the timeout flag for expiry.
    script.push_str(&format!(
        "\tset doh_v4 {{\n\t\ttype ipv4_addr;\n\t\tflags interval,timeout;\n\t\tsize {DOH_SET_SIZE};\n\t}}\n"
    ));
    script.push_str(&format!(
        "\tset doh_v6 {{\n\t\ttype ipv6_addr;\n\t\tflags interval,timeout;\n\t\tsize {DOH_SET_SIZE};\n\t}}\n"
    ));
    // An operator-owned sinkhole address, reachable on web ports so its
    // block page loads. The default sinkhole needs no set: T3 redirects
    // it to the proxy, whose deny path serves the page.
    if input.policy.dns.on_deny == enclave_netpolicy::policy::OnDeny::Sinkhole {
        match input.policy.dns.sinkhole_address {
            Some(std::net::IpAddr::V4(addr)) => {
                script.push_str(&format!(
                    "\tset sinkhole_v4 {{\n\t\ttype ipv4_addr;\n\t\tflags interval;\n\t\telements = {{ {addr}/32 }};\n\t}}\n"
                ));
            }
            Some(std::net::IpAddr::V6(addr)) => {
                script.push_str(&format!(
                    "\tset sinkhole_v6 {{\n\t\ttype ipv6_addr;\n\t\tflags interval;\n\t\telements = {{ {addr}/128 }};\n\t}}\n"
                ));
            }
            None => {}
        }
    }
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

/// Whether the policy wants T3 interception: `sni` level or above, in
/// any mode (observe-only modes redirect to watch, not to block).
fn t3_active(policy: &Policy) -> bool {
    policy.enforcement >= EnforcementLevel::Sni
}

/// Whether L7 steering must also cover statically-allowed CIDRs: any
/// live rule with URL matchers needs its hosts' traffic judged past
/// T1, and a direct-IP dial into a statically-allowed CIDR carries no
/// DNS pin to steer it. Without this the proxy never sees those flows
/// and URL rules go unenforced for IP dials (the static accept relays
/// them direct). Scoped to URL-bearing policies only: plain CIDR
/// allows keep flowing direct, so an owned sinkhole still refuses
/// fast, unredirected, and non-URL phases pay no proxying cost.
fn needs_l7_static_steering(policy: &Policy) -> bool {
    ordered_rules(policy)
        .iter()
        .any(|rule| !rule.urls.is_empty())
}

/// The proxied TCP ports: 80, 443, and configured extras, deduped.
fn t3_ports(policy: &Policy) -> Vec<u16> {
    let mut ports = vec![80, 443];
    ports.extend(policy.tls.tls_ports.iter().copied());
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn render_dstnat(
    script: &mut String,
    footprints: &[RuleFootprint],
    list_sets: usize,
    input: &GenInput<'_>,
) {
    script.push_str(&format!(
        "\tchain {DSTNAT_CHAIN} {{\n\t\ttype nat hook output priority dstnat;\n\
         \t\tudp dport 53 counter dnat ip to {}:53 comment \"enclave-dns\"\n\
         \t\ttcp dport 53 counter dnat ip to {}:53 comment \"enclave-dns\"\n",
        input.netd_ip, input.netd_ip,
    ));
    // T3 stays T1's junior: under default-deny only traffic already
    // admitted to an allow rule's dynamic set redirects (deny rules keep
    // the final word on the proxied upstream leg, which netd dials from
    // this namespace). Default-allow and observe-only modes redirect
    // everything, to enforce or to watch. IPv4 only: without bridge v6
    // there is no v6 proxy address, so v6 stays T1/T2-only.
    //
    // REDIRECT, not DNAT: the listener lives in this netns (conntrack is
    // per-netns, so a cross-namespace DNAT would blind SO_ORIGINAL_DST).
    // The rewrite sets daddr to 127.0.0.1 while oif stays the egress
    // device, so the filter accepts the rewritten port explicitly (see
    // the T3 note there). The mark exclusion keeps netd's own upstream
    // dials (marked, same namespace) from looping back in.
    if t3_active(input.policy) {
        let ports = t3_ports(input.policy)
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let proxy = super::ipam::NETD_PROXY_PORT;
        let mark = super::ipam::NETD_UPSTREAM_MARK;
        let gated = input.policy.mode == Mode::Enforce
            && input.policy.effective_default() == DefaultAction::Deny;
        if gated {
            for footprint in footprints {
                if footprint.action != Action::Allow {
                    continue;
                }
                let Some(index) = footprint.dynamic else {
                    continue;
                };
                script.push_str(&format!(
                    "\t\ttcp dport {{ {ports} }} ip daddr @{} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
                    dynamic_set("v4", index),
                ));
            }
            // L7 static steering (see needs_l7_static_steering): precise
            // dynamic pins first, then the broader static catch for
            // URL-bearing policies. Same proxy either way, so order only
            // shapes counters. Deny statics stay unredirected: denied
            // traffic drops at T1 and must never reach the proxy.
            if needs_l7_static_steering(input.policy) {
                for footprint in footprints {
                    if footprint.action != Action::Allow || footprint.static_v4.is_empty() {
                        continue;
                    }
                    script.push_str(&format!(
                        "\t\ttcp dport {{ {ports} }} ip daddr @{} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
                        static_set(Action::Allow, "v4", footprint.index),
                    ));
                }
            }
            for index in 0..list_sets {
                let (set_v4, _) = list_insertion_sets(index);
                script.push_str(&format!(
                    "\t\ttcp dport {{ {ports} }} ip daddr @{set_v4} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
                ));
            }
        } else {
            // v4 only, like the gated pins above: the proxy listens
            // v4, so a family-blind redirect would shunt v6 into a
            // listener that cannot take it. v6 stays T1/T2-only.
            script.push_str(&format!(
                "\t\ttcp dport {{ {ports} }} meta nfproto ipv4 meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
            ));
        }
        // The default sinkhole is proxy-served: redirect it ungated so
        // denied names land on the deny path's block page. An explicit
        // sinkhole is owner-served instead (statically allowed below),
        // never redirected.
        if input.policy.dns.on_deny == enclave_netpolicy::policy::OnDeny::Sinkhole
            && input.policy.dns.sinkhole_address.is_none()
        {
            let sink = enclave_netpolicy::policy::DEFAULT_SINKHOLE_V4;
            script.push_str(&format!(
                "\t\ttcp dport {{ {ports} }} ip daddr {sink} meta mark != {mark:#x} counter redirect to :{proxy} comment \"enclave-t3\"\n",
            ));
        }
    }
    script.push_str("\t}\n");
}

fn render_filter(
    script: &mut String,
    footprints: &[RuleFootprint],
    list_sets: usize,
    input: &GenInput<'_>,
) {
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
        // the rest stay under policy control. v6 DNS drops: the v4
        // dnat cannot catch this family and there is no v6 resolver
        // address, so direct v6 DNS would bypass T2 — fail closed
        // instead (AAAA answers arrive over the v4 transport).
        script.push_str(&format!(
            "\t\ticmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect }} counter accept comment \"{ALLOW_TAG}\"\n"
        ));
        script.push_str(&format!(
            "\t\tmeta nfproto ipv6 udp dport 53 counter drop comment \"{DENY_TAG}\"\n\
             \t\tmeta nfproto ipv6 tcp dport 53 counter drop comment \"{DENY_TAG}\"\n"
        ));
    }
    // Tiny non-first fragments: local stacks never emit them, and overlap
    // games hide headers from the matches below. (IPv6 output is either
    // dropped wholesale above or trusted to the stack's reassembly.)
    script.push_str(&format!(
        "\t\tip frag-off & 0x1fff != 0 ip length < 68 counter drop comment \"{DENY_TAG}\"\n"
    ));
    script.push_str(&format!(
        "\t\tct state invalid counter drop comment \"{DENY_TAG}\"\n"
    ));
    // The T3 redirect rewrites daddr to 127.0.0.1 while oif stays the
    // egress interface (proven live: `oif \"eth0\" ... daddr 127.0.0.1`),
    // so redirected SYNs match neither the loopback accept above nor any
    // allow below, and the static loopback block would drop them. Accept
    // the rewritten port explicitly, before the static blocks. Direct
    // connects to the proxy port stay policy-gated: the proxy enforces
    // T3 itself and its upstream dial still faces T1.
    if t3_active(policy) {
        let proxy = super::ipam::NETD_PROXY_PORT;
        script.push_str(&format!(
            "\t\tip daddr 127.0.0.1 tcp dport {proxy} counter accept comment \"{ALLOW_TAG}\"\n"
        ));
    }
    // An operator-owned sinkhole stays reachable on web ports so its
    // block page loads, ahead of the static blocks (it may name
    // loopback or LAN space the blocks otherwise deny).
    if policy.dns.on_deny == enclave_netpolicy::policy::OnDeny::Sinkhole {
        match policy.dns.sinkhole_address {
            Some(std::net::IpAddr::V4(_)) => {
                script.push_str(&format!(
                    "\t\tip daddr @sinkhole_v4 tcp dport {{ 80, 443 }} counter accept comment \"{ALLOW_TAG}\"\n"
                ));
            }
            Some(std::net::IpAddr::V6(_)) => {
                script.push_str(&format!(
                    "\t\tip6 daddr @sinkhole_v6 tcp dport {{ 80, 443 }} counter accept comment \"{ALLOW_TAG}\"\n"
                ));
            }
            None => {}
        }
    }
    script.push_str(&format!(
        "\t\tip daddr @static_deny_v4 counter drop comment \"{DENY_TAG}\"\n\
         \t\tip6 daddr @static_deny_v6 counter drop comment \"{DENY_TAG}\"\n"
    ));
    // The redirected resolver traffic: after DNAT every port-53 packet
    // aims at `netd`, and it must be accepted before the default verdict.
    script.push_str(&format!(
        "\t\tip daddr {} udp dport 53 counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tip daddr {} tcp dport 53 counter accept comment \"{ALLOW_TAG}\"\n",
        input.netd_ip, input.netd_ip,
    ));
    // Redirected proxy traffic is accepted above, next to the static
    // blocks it must precede (see the T3 note there).
    if enforcing {
        // Denies first (unchanged order), then port-naming allows: only
        // a rule that names the port wins over the protocol drops.
        for footprint in footprints
            .iter()
            .filter(|footprint| footprint.action == Action::Deny)
        {
            render_footprint(script, footprint);
        }
        for footprint in footprints
            .iter()
            .filter(|footprint| footprint.action == Action::Allow && footprint.names_ports)
        {
            render_footprint(script, footprint);
        }
        // Protocol drops sit after port-naming allows but before
        // portless ones: a portless allow never mentioned DoT/QUIC/DoH,
        // so it must not preempt their handling. Default accepts sort
        // below for the same reason (insertion status must not change
        // DoT/QUIC/DoH treatment).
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
        for footprint in footprints
            .iter()
            .filter(|footprint| footprint.action == Action::Allow && !footprint.names_ports)
        {
            render_footprint(script, footprint);
        }
        // Allow-list admissions sort with the portless allows: lists
        // name no ports, so protocol drops keep precedence over them.
        for index in 0..list_sets {
            let (set_v4, set_v6) = list_insertion_sets(index);
            script.push_str(&format!(
                "\t\tip daddr @{set_v4} counter accept comment \"{ALLOW_TAG}\"\n\
                 \t\tip6 daddr @{set_v6} counter accept comment \"{ALLOW_TAG}\"\n"
            ));
        }
        if policy.effective_default() == DefaultAction::Allow {
            let (shared_v4, shared_v6) = insertion_sets(None);
            script.push_str(&format!(
                "\t\tip daddr @{shared_v4} counter accept comment \"{ALLOW_TAG}\"\n\
                 \t\tip6 daddr @{shared_v6} counter accept comment \"{ALLOW_TAG}\"\n"
            ));
        }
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
    // The only legitimate door into the namespace is the daemon's
    // published-port proxy, which enters over loopback after evaluating
    // the workspace ingress section; direct arrivals (host included)
    // drop. Monitor and learn stay observation-only and skip the chain.
    if enforcing {
        render_input(script, input);
    }
}

/// Input chain: loopback and replies pass, everything else drops counted.
/// With v6 egress, neighbor discovery and router advertisements pass too,
/// or SLAAC breaks under the drop.
fn render_input(script: &mut String, input: &GenInput<'_>) {
    script.push_str(&format!(
        "\tchain in {{\n\t\ttype filter hook input priority 0; policy drop;\n\
         \t\tiifname \"lo\" counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tct state established,related counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tct state invalid counter drop comment \"{DENY_TAG}\"\n"
    ));
    if input.ipv6_egress {
        script.push_str(&format!(
            "\t\ticmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-redirect }} counter accept comment \"{ALLOW_TAG}\"\n"
        ));
    }
    script.push_str(&format!("\t\tcounter drop comment \"{DENY_TAG}\"\n\t}}\n"));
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
