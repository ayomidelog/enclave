//! nftables backend for workspace network policy.
//!
//! Each workspace netns gets a table `enclave_ws` holding the egress and
//! ingress chains. Live updates replace the table with one `nft -f` run,
//! which the kernel applies atomically: a bad ruleset is rejected whole and
//! the old one keeps enforcing. Every verdict rule carries a counter and a
//! tag comment, so the summary endpoint reads allowed/denied packets and
//! bytes out of `nft --json`.

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::OnceLock;

use anyhow::{Context, Result};

use crate::hostcmd::HostCommand;

use super::policy::{DnsMode, EgressAction, PolicyDefault, WorkspaceNetworkPolicy};
use super::{dns, ipam};

pub const TABLE: &str = "enclave_ws";
pub const EGRESS_CHAIN: &str = "enclave_out";
pub const INGRESS_CHAIN: &str = "enclave_in";
pub const ALLOW_TAG: &str = "enclave-allow";
pub const DENY_TAG: &str = "enclave-deny";
const CONNLIMIT_SET: &str = "connlimit";
const FQDN_SET_PREFIX: &str = "allowed_v4_";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub allowed_packets: u64,
    pub allowed_bytes: u64,
    pub denied_packets: u64,
    pub denied_bytes: u64,
}

static AVAILABLE: OnceLock<bool> = OnceLock::new();

/// Whether this host can enforce policy with nftables.
///
/// The binary must exist and the kernel must answer a table listing, which
/// proves nf_tables support rather than only an installed CLI.
pub fn available() -> bool {
    *AVAILABLE.get_or_init(probe_available)
}

fn probe_available() -> bool {
    let binary = HostCommand::new("nft").args(["--version"]).run();
    if !binary.is_ok_and(|output| output.success()) {
        return false;
    }
    HostCommand::new("nft")
        .args(["list", "tables"])
        .output_cap(64 * 1024)
        .run()
        .is_ok_and(|output| output.success())
}

/// The FQDN set holding one egress rule's resolved addresses.
pub fn fqdn_set_name(rule_index: usize) -> String {
    format!("{FQDN_SET_PREFIX}{rule_index}")
}

/// Whether the policy needs the DNS proxy: proxy mode plus FQDN targets.
pub fn requires_proxy(policy: &WorkspaceNetworkPolicy) -> bool {
    policy.dns.mode == DnsMode::Proxy && policy.has_fqdn()
}

/// Map every FQDN target of an allow rule to the set the proxy fills.
///
/// Outside proxy mode there are no sets: the resolved static addresses are
/// compiled straight into the rules.
pub fn fqdn_sets(policy: &WorkspaceNetworkPolicy) -> Vec<(String, String)> {
    if !requires_proxy(policy) {
        return Vec::new();
    }
    let mut sets = Vec::new();
    for (index, rule) in policy.egress.iter().enumerate() {
        if rule.action != EgressAction::Allow {
            continue;
        }
        for target in &rule.to {
            if is_fqdn(target) {
                sets.push((target.clone(), fqdn_set_name(index)));
            }
        }
    }
    sets
}

fn is_fqdn(target: &str) -> bool {
    !target.contains('/') && IpAddr::from_str(target).is_err()
}

/// Render the atomic replacement script for `nft -f`.
///
/// `policy` is the operator's policy and `resolved` the same policy with
/// non-wildcard FQDNs resolved to IPs. Allow rules match FQDN targets against
/// the timeout sets the DNS proxy keeps filled; deny rules use the resolved
/// addresses so a refusal never depends on a live resolution.
pub fn ruleset(policy: &WorkspaceNetworkPolicy, resolved: &WorkspaceNetworkPolicy) -> String {
    let use_sets = requires_proxy(policy);
    // destroy, not flush: flush keeps set definitions and their elements, so
    // FQDN addresses admitted under a removed rule would survive every
    // reapply and be inherited by a later rule reusing the set index.
    let mut script = format!("destroy table inet {TABLE}\ntable inet {TABLE} {{\n");
    for (index, rule) in policy.egress.iter().enumerate() {
        if use_sets && rule.action == EgressAction::Allow && rule.to.iter().any(|t| is_fqdn(t)) {
            script.push_str(&format!(
                "\tset {} {{\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\ttimeout 5m\n\t}}\n",
                fqdn_set_name(index)
            ));
        }
    }
    if policy.limits.max_connections.is_some() {
        script.push_str(&format!(
            "\tset {CONNLIMIT_SET} {{\n\t\ttype ipv4_addr\n\t\tsize 1024\n\t\tflags dynamic\n\t}}\n"
        ));
    }
    script.push_str(&format!(
        "\tchain out {{\n\t\ttype filter hook output priority 0; policy accept;\n\t\tjump {EGRESS_CHAIN}\n\t}}\n"
    ));
    script.push_str(&format!("\tchain {EGRESS_CHAIN} {{\n"));
    script.push_str(&format!(
        "\t\toifname \"lo\" counter accept comment \"{ALLOW_TAG}\"\n\
         \t\tct state established,related counter accept comment \"{ALLOW_TAG}\"\n"
    ));
    dns_rules(&mut script, policy);
    for (index, rule) in policy.egress.iter().enumerate() {
        egress_rule(&mut script, use_sets, resolved, index, rule);
    }
    // The legacy backend matches IPv4 only. When the policy restricts egress
    // at all, IPv6 must not fall through the v4 rules to the default verdict:
    // drop it here (workspaces receive no IPv6 addressing, and the bridge
    // has IPv6 disabled, so no legitimate v6 flow exists to break).
    if !policy.egress.is_empty() || policy.default == PolicyDefault::Deny {
        script.push_str(&format!(
            "\t\tip6 daddr ::/0 counter drop comment \"{DENY_TAG}\"\n"
        ));
    }
    // Cloud metadata is never a legitimate egress target unless an allow
    // rule names it explicitly; drop it ahead of the default verdict so
    // default-allow policies do not admit it by omission.
    if !policy.egress.iter().any(|rule| {
        rule.action == EgressAction::Allow
            && rule
                .to
                .iter()
                .any(|target| addr_in_target(&IpAddr::V4(METADATA_IPV4), target))
    }) {
        script.push_str(&format!(
            "\t\tip daddr {METADATA_IPV4} counter drop comment \"{DENY_TAG}\"\n"
        ));
    }
    if let Some(max) = policy.limits.max_connections {
        script.push_str(&format!(
            "\t\tct state new add @{CONNLIMIT_SET} {{ ip daddr ct count over {max} }} counter drop comment \"{DENY_TAG}\"\n"
        ));
    }
    if let Some(bps) = policy.limits.egress_bps {
        let (rate, unit) = rate_parts(bps);
        script.push_str(&format!(
            "\t\tlimit rate over {rate} {unit}/second counter drop comment \"{DENY_TAG}\"\n"
        ));
    }
    match policy.default {
        PolicyDefault::Allow => {
            script.push_str(&format!("\t\tcounter accept comment \"{ALLOW_TAG}\"\n"))
        }
        PolicyDefault::Deny => {
            script.push_str(&format!("\t\tcounter drop comment \"{DENY_TAG}\"\n"));
        }
    }
    script.push_str("\t}\n");
    if !policy.ingress.is_empty() {
        script.push_str(&format!(
            "\tchain in {{\n\t\ttype filter hook input priority 0; policy accept;\n\t\tjump {INGRESS_CHAIN}\n\t}}\n"
        ));
        script.push_str(&format!("\tchain {INGRESS_CHAIN} {{\n"));
        script.push_str(&format!(
            "\t\tiifname \"lo\" counter accept comment \"{ALLOW_TAG}\"\n\
             \t\tct state established,related counter accept comment \"{ALLOW_TAG}\"\n"
        ));
        for rule in &policy.ingress {
            let sources = if rule.from.is_empty() {
                vec![None]
            } else {
                rule.from.iter().map(|s| Some(s.as_str())).collect()
            };
            for source in sources {
                script.push_str(&format!(
                    "\t\t{}{} counter accept comment \"{ALLOW_TAG}\"\n",
                    source.map(|s| format!("ip saddr {s} ")).unwrap_or_default(),
                    transport_match(&rule.ports, rule.protocol.as_deref()),
                ));
            }
        }
        script.push_str(&format!("\t\tcounter drop comment \"{DENY_TAG}\"\n\t}}\n"));
    }
    script.push_str("}\n");
    script
}

fn dns_rules(script: &mut String, policy: &WorkspaceNetworkPolicy) {
    if policy.egress.is_empty() && policy.dns.mode != DnsMode::Disabled {
        return;
    }
    match policy.dns.mode {
        DnsMode::Disabled => {
            script.push_str(&format!(
                "\t\tudp dport 53 counter drop comment \"{DENY_TAG}\"\n\
                 \t\ttcp dport 53 counter drop comment \"{DENY_TAG}\"\n"
            ));
        }
        DnsMode::Proxy if policy.has_fqdn() => {
            script.push_str(&format!(
                "\t\tip daddr {} udp dport 53 counter accept comment \"{ALLOW_TAG}\"\n\
                 \t\tip daddr {} tcp dport 53 counter accept comment \"{ALLOW_TAG}\"\n",
                ipam::GATEWAY_IP,
                ipam::GATEWAY_IP
            ));
        }
        DnsMode::Proxy | DnsMode::Host => {
            let mut resolvers = vec![ipam::GATEWAY_IP.to_string()];
            resolvers.extend(
                dns::resolver_ips()
                    .into_iter()
                    .filter_map(|address| match address {
                        IpAddr::V4(address) => Some(address.to_string()),
                        IpAddr::V6(_) => None,
                    }),
            );
            resolvers.sort();
            resolvers.dedup();
            for resolver in resolvers {
                script.push_str(&format!(
                    "\t\tip daddr {resolver} udp dport 53 counter accept comment \"{ALLOW_TAG}\"\n\
                     \t\tip daddr {resolver} tcp dport 53 counter accept comment \"{ALLOW_TAG}\"\n"
                ));
            }
        }
    }
}

fn egress_rule(
    script: &mut String,
    use_sets: bool,
    resolved: &WorkspaceNetworkPolicy,
    index: usize,
    rule: &super::policy::EgressRule,
) {
    let (verdict, tag) = match rule.action {
        EgressAction::Allow => ("accept", ALLOW_TAG),
        EgressAction::Deny => ("drop", DENY_TAG),
    };
    let transport = transport_match(&rule.ports, rule.protocol.as_deref());
    if use_sets && rule.action == EgressAction::Allow && rule.to.iter().any(|t| is_fqdn(t)) {
        let set = fqdn_set_name(index);
        script.push_str(&format!(
            "\t\tip daddr @{set}{} counter {verdict} comment \"{tag}\"\n",
            padded(&transport)
        ));
        for target in &rule.to {
            if is_fqdn(target) {
                continue;
            }
            script.push_str(&format!(
                "\t\tip daddr {target}{} counter {verdict} comment \"{tag}\"\n",
                padded(&transport)
            ));
        }
        return;
    }
    let targets = resolved
        .egress
        .get(index)
        .map(|rule| rule.to.clone())
        .unwrap_or_default();
    if targets.is_empty() {
        script.push_str(&format!(
            "\t\t{}counter {verdict} comment \"{tag}\"\n",
            padded(&transport)
        ));
        return;
    }
    for target in &targets {
        script.push_str(&format!(
            "\t\tip daddr {target}{} counter {verdict} comment \"{tag}\"\n",
            padded(&transport)
        ));
    }
}

fn transport_match(ports: &[u16], protocol: Option<&str>) -> String {
    if ports.is_empty() {
        // Protocol-only rules (from the legacy fallback translator) must
        // still constrain the protocol; returning empty here silently
        // widened a TCP-only rule to any protocol.
        return protocol.unwrap_or_default().to_string();
    }
    let protocol = protocol.unwrap_or("tcp");
    if ports.len() == 1 {
        return format!("{protocol} dport {}", ports[0]);
    }
    let list = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!("{protocol} dport {{ {list} }}")
}

fn padded(fragment: &str) -> String {
    if fragment.is_empty() {
        String::new()
    } else {
        format!(" {fragment}")
    }
}

fn rate_parts(bits_per_second: u64) -> (u64, &'static str) {
    let bytes = bits_per_second / 8;
    if bytes >= 1024 * 1024 {
        (bytes / (1024 * 1024), "mbytes")
    } else if bytes >= 1024 {
        (bytes / 1024, "kbytes")
    } else {
        (bytes.max(1), "bytes")
    }
}

/// Apply the policy inside the workspace netns, replacing the table atomically.
pub fn apply(
    policy: &WorkspaceNetworkPolicy,
    resolved: &WorkspaceNetworkPolicy,
    pid: u32,
) -> Result<()> {
    HostCommand::new("nft")
        .args(["add", "table", "inet", TABLE])
        .netns(pid)
        .run_checked()
        .context("failed to create the workspace nft table")?;
    let script = ruleset(policy, resolved);
    let output = HostCommand::new("nft")
        .args(["-f", "-"])
        .netns(pid)
        .stdin(script.into_bytes())
        .run()
        .context("failed to apply the workspace nft ruleset")?;
    if !output.success() {
        anyhow::bail!(
            "nft -f failed for workspace network policy ({}): {}",
            output.status,
            output.stderr_text().trim()
        );
    }
    Ok(())
}

/// Remove the workspace table, ignoring the case where it never existed.
pub fn remove(pid: u32) -> Result<()> {
    let output = HostCommand::new("nft")
        .args(["delete", "table", "inet", TABLE])
        .netns(pid)
        .run()
        .context("failed to remove the workspace nft table")?;
    if output.success() || output.stderr_text().contains("No such file or directory") {
        return Ok(());
    }
    anyhow::bail!(
        "nft delete table failed ({}): {}",
        output.status,
        output.stderr_text().trim()
    );
}

/// Admit resolved addresses into the workspace's T1 sets.
///
/// Each element carries a timeout and an attribution comment (`domain`
/// plus rule id), so `network explain` and the logs can say why an IP is
/// reachable. `comment` is author-controlled input (rule ids), so it is
/// quoted and escaped: an id must never break out of the nft string.
pub fn admit_addrs(
    pid: u32,
    set_v4: &str,
    set_v6: &str,
    v4: &[std::net::Ipv4Addr],
    v6: &[std::net::Ipv6Addr],
    ttl_secs: u64,
    comment: &str,
) -> Result<()> {
    admit_into_set(pid, set_v4, v4, ttl_secs, comment)?;
    admit_into_set(pid, set_v6, v6, ttl_secs, comment)?;
    Ok(())
}

fn admit_into_set<T: std::fmt::Display>(
    pid: u32,
    set: &str,
    addrs: &[T],
    ttl_secs: u64,
    comment: &str,
) -> Result<()> {
    if addrs.is_empty() {
        return Ok(());
    }
    let elements = admit_elements_arg(addrs, ttl_secs, comment);
    HostCommand::new("nft")
        .args([
            "add".to_string(),
            "element".to_string(),
            "inet".to_string(),
            TABLE.to_string(),
            set.to_string(),
            format!("{{ {elements} }}"),
        ])
        .netns(pid)
        .run_checked()
        .with_context(|| format!("failed to admit addresses into nft set {set}"))?;
    Ok(())
}

/// Install permanent attributed elements into one set (no timeout):
/// static protections like the built-in DoH networks. Idempotent:
/// re-adding identical elements is a no-op.
pub fn install_static_elements(
    pid: u32,
    set: &str,
    elements: &[String],
    comment: &str,
) -> Result<()> {
    if elements.is_empty() {
        return Ok(());
    }
    let quoted = quote_comment(comment);
    let literal = elements
        .iter()
        .map(|element| format!("{element} comment {quoted}"))
        .collect::<Vec<_>>()
        .join(", ");
    HostCommand::new("nft")
        .args([
            "add".to_string(),
            "element".to_string(),
            "inet".to_string(),
            TABLE.to_string(),
            set.to_string(),
            format!("{{ {literal} }}"),
        ])
        .netns(pid)
        .run_checked()
        .with_context(|| format!("failed to install static elements into nft set {set}"))?;
    Ok(())
}

/// Render one `add element` set literal: timed, attributed elements.
fn admit_elements_arg<T: std::fmt::Display>(addrs: &[T], ttl_secs: u64, comment: &str) -> String {
    let quoted = quote_comment(comment);
    addrs
        .iter()
        .map(|addr| format!("{addr} timeout {ttl_secs}s comment {quoted}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Quote an nft element comment. Backslashes and double quotes escape;
/// anything else passes through (names and rule ids are printable).
fn quote_comment(comment: &str) -> String {
    let mut quoted = String::with_capacity(comment.len() + 2);
    quoted.push('"');
    for byte in comment.bytes() {
        match byte {
            b'\\' | b'"' => {
                quoted.push('\\');
                quoted.push(byte as char);
            }
            // Control bytes (incl. newlines from unvalidated names) would
            // break out of the one-line element literal.
            0x00..=0x1f | 0x7f => quoted.push('?'),
            _ => quoted.push(byte as char),
        }
    }
    quoted.push('"');
    quoted
}

/// Add resolved proxy addresses to one FQDN set with a TTL in seconds.
pub fn allow_fqdn_ips(pid: u32, set: &str, ips: &[String], ttl_secs: u64) -> Result<()> {
    if ips.is_empty() {
        return Ok(());
    }
    let elements = ips
        .iter()
        .map(|ip| format!("{ip} timeout {ttl_secs}s"))
        .collect::<Vec<_>>()
        .join(", ");
    HostCommand::new("nft")
        .args([
            "add".to_string(),
            "element".to_string(),
            "inet".to_string(),
            TABLE.to_string(),
            set.to_string(),
            format!("{{ {elements} }}"),
        ])
        .netns(pid)
        .run_checked()
        .with_context(|| format!("failed to add proxy addresses to nft set {set}"))?;
    Ok(())
}

/// One dynamic set element: the admitted address and its attribution
/// comment (`domain rule-id`), for revocation decisions on narrowing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetElement {
    pub addr: std::net::IpAddr,
    pub comment: Option<String>,
}

/// List a dynamic set's elements with their comments.
///
/// A missing set reads as empty: revocation snapshots run before the new
/// ruleset lands, and a set the old policy never defined contributes
/// nothing to revoke.
pub fn list_set_elements(pid: u32, set: &str) -> Result<Vec<SetElement>> {
    let output = HostCommand::new("nft")
        .args(["--json", "list", "set", "inet", TABLE, set])
        .netns(pid)
        .output_cap(8 * 1024 * 1024)
        .run()
        .with_context(|| format!("failed to list nft set {set}"))?;
    if !output.success() {
        if output.stderr_text().contains("No such file or directory") {
            return Ok(Vec::new());
        }
        anyhow::bail!(
            "nft list set {set} failed ({}): {}",
            output.status,
            output.stderr_text().trim()
        );
    }
    parse_set_elements(&output.stdout_text(), set)
}

fn parse_set_elements(rendered: &str, set: &str) -> Result<Vec<SetElement>> {
    let parsed: serde_json::Value =
        serde_json::from_str(rendered).with_context(|| format!("failed to parse nft set {set}"))?;
    let mut elements = Vec::new();
    let entries = parsed
        .get("nftables")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    for entry in &entries {
        let Some(members) = entry
            .get("set")
            .and_then(|set| set.get("elem"))
            .and_then(|elem| elem.as_array())
        else {
            continue;
        };
        for member in members {
            let Some(item) = member.get("elem") else {
                continue;
            };
            let Some(addr) = item
                .get("val")
                .and_then(|val| val.as_str())
                .and_then(|text| text.parse::<std::net::IpAddr>().ok())
            else {
                continue;
            };
            elements.push(SetElement {
                addr,
                comment: item
                    .get("comment")
                    .and_then(|comment| comment.as_str())
                    .map(str::to_string),
            });
        }
    }
    Ok(elements)
}

/// Sum the tagged verdict counters across both policy chains.
///
/// A missing table means no policy is installed, which reads as zeros rather
/// than an error so fresh workspaces summarize cleanly.
pub fn read_counters(pid: u32) -> Result<Counters> {
    let mut counters = Counters::default();
    for chain in [EGRESS_CHAIN, INGRESS_CHAIN] {
        let output = HostCommand::new("nft")
            .args(["--json", "list", "chain", "inet", TABLE, chain])
            .netns(pid)
            .output_cap(1024 * 1024)
            .run()
            .with_context(|| format!("failed to read nft chain {chain}"))?;
        if !output.success() {
            if output.stderr_text().contains("No such file or directory") {
                continue;
            }
            anyhow::bail!(
                "nft list chain {chain} failed ({}): {}",
                output.status,
                output.stderr_text().trim()
            );
        }
        add_chain_counters(&mut counters, &output.stdout_text())
            .with_context(|| format!("failed to parse nft chain {chain}"))?;
    }
    Ok(counters)
}

fn add_chain_counters(counters: &mut Counters, rendered: &str) -> Result<()> {
    let parsed: serde_json::Value = serde_json::from_str(rendered)?;
    let Some(entries) = parsed.get("nftables").and_then(|value| value.as_array()) else {
        return Ok(());
    };
    for entry in entries {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        let tagged = match rule.get("comment").and_then(|value| value.as_str()) {
            Some(ALLOW_TAG) => Some(false),
            Some(DENY_TAG) => Some(true),
            _ => None,
        };
        let Some(denied) = tagged else {
            continue;
        };
        let Some(expr) = rule.get("expr").and_then(|value| value.as_array()) else {
            continue;
        };
        for step in expr {
            if let Some(counter) = step.get("counter") {
                let packets = counter.get("packets").and_then(|v| v.as_u64()).unwrap_or(0);
                let bytes = counter.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                if denied {
                    counters.denied_packets += packets;
                    counters.denied_bytes += bytes;
                } else {
                    counters.allowed_packets += packets;
                    counters.allowed_bytes += bytes;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/network/nft.rs"]
mod tests;

const METADATA_IPV4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

/// Whether a legacy rule target (exact IP or CIDR) covers `addr`.
fn addr_in_target(addr: &IpAddr, target: &str) -> bool {
    if let Ok(exact) = target.parse::<IpAddr>() {
        return exact == *addr;
    }
    let Some((network, prefix)) = target.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<Ipv4Addr>(), prefix.parse::<u32>()) else {
        return false;
    };
    let IpAddr::V4(addr) = addr else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(*addr) & mask == u32::from(network) & mask
}
