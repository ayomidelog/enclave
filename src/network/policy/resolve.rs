use super::*;

impl WorkspaceNetworkPolicy {
    /// Resolve FQDN destinations into IPv4 rules.
    ///
    /// The iptables backend has no DNS proxy, so the daemon's host resolver is
    /// used when the policy is applied and on each refresh. Only IPv4
    /// addresses are installed because the enforcement path is the IPv4
    /// iptables tables. Wildcards need the proxy, so they need the nft backend.
    pub fn resolved(&self) -> Result<Self> {
        let mut resolved = self.clone();
        for rule in &mut resolved.egress {
            let mut destinations = Vec::new();
            for target in &rule.to {
                destinations.extend(resolve_target(target)?);
            }
            destinations.sort();
            destinations.dedup();
            rule.to = destinations;
        }
        Ok(resolved)
    }

    /// Resolve only the deny rules' FQDNs, leaving allow rules for the proxy.
    ///
    /// The nft proxy path matches allowed names against timeout sets the DNS
    /// proxy fills, so resolving them here would only add failure modes (and
    /// wildcards cannot resolve at all). Denials stay static.
    pub fn resolved_deny_only(&self) -> Result<Self> {
        let mut resolved = self.clone();
        for rule in &mut resolved.egress {
            if rule.action == EgressAction::Deny {
                let mut destinations = Vec::new();
                for target in &rule.to {
                    destinations.extend(resolve_target(target)?);
                }
                destinations.sort();
                destinations.dedup();
                rule.to = destinations;
            }
        }
        Ok(resolved)
    }
}

fn resolve_target(target: &str) -> Result<Vec<String>> {
    if target.contains('/') || IpAddr::from_str(target).is_ok() {
        return Ok(vec![target.to_string()]);
    }
    if target.starts_with("*.") {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            format!("wildcard FQDN {target} requires the nft backend with DNS proxy"),
        ));
    }
    let addresses = (target, 0)
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve FQDN {target}"))?;
    let mut found = BTreeSet::new();
    for address in addresses {
        if let IpAddr::V4(address) = address.ip() {
            found.insert(address.to_string());
        }
    }
    if found.is_empty() {
        bail!("FQDN {target} has no IPv4 address");
    }
    Ok(found.into_iter().collect())
}
