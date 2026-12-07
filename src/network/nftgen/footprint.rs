use super::*;

/// Collect every rule's T1 footprint in render order: denies first across
/// all layers, then allows. Rules that match nothing at T1 (pure domain
/// denies, URL denies, port-qualified ICMP denies) are skipped: the engine
/// does not fire them at T1 either, so rendering nothing mirrors it.
pub(crate) fn footprints(policy: &Policy) -> Vec<RuleFootprint> {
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
pub(crate) fn ordered_rules(policy: &Policy) -> Vec<&Rule> {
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

pub(crate) fn dynamic_set(family: &str, index: usize) -> String {
    format!("allowed_{family}_{index}")
}
