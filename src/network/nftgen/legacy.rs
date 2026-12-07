use super::*;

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
) -> Result<crate::network::policy::WorkspaceNetworkPolicy> {
    use crate::network::policy::{EgressAction, EgressRule, PolicyDefault};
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
        return Ok(crate::network::policy::WorkspaceNetworkPolicy {
            preset: None,
            default: crate::network::policy::PolicyDefault::Allow,
            egress,
            ingress: Vec::new(),
            dns: crate::network::policy::NetworkDnsPolicy {
                mode: crate::network::policy::DnsMode::Host,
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
    Ok(crate::network::policy::WorkspaceNetworkPolicy {
        preset: None,
        default: match policy.effective_default() {
            DefaultAction::Allow => PolicyDefault::Allow,
            DefaultAction::Deny => PolicyDefault::Deny,
        },
        egress,
        ingress: Vec::new(),
        dns: crate::network::policy::NetworkDnsPolicy {
            mode: crate::network::policy::DnsMode::Host,
            servers: Vec::new(),
            log_queries: false,
        },
        limits: Default::default(),
    })
}
