use super::*;

/// Ensure the built-in DoH names snapshot is installed in `netd` and
/// return its exact reference for the policy push. Seeds on first use;
/// fails the apply closed when the seed or install fails, so DoH
/// endpoints never resolve past an uninstalled matcher.
pub fn ensure_doh_builtin(state_dir: &Path) -> Result<String> {
    let resolved =
        crate::network::lists::ensure_builtin(state_dir, crate::network::lists::BUILTIN_DOH_NAMES)?;
    install_snapshot(state_dir, &resolved)?;
    Ok(format!("{}@{}", resolved.name, resolved.version))
}

/// Addresses not already covered by the static DoH networks. The
/// dynamic feed skips covered addresses: re-adding a permanent static
/// element with a TTL would convert it to an expiring one, opening a
/// bypass when it lapses. Load failures feed everything (protective:
/// a missed insert opens a bypass, a redundant one only refreshes).
pub(crate) fn doh_uncovered_addrs(state_dir: &Path, addrs: &[IpAddr]) -> Vec<IpAddr> {
    let covered = || -> Result<Vec<bool>> {
        let resolved = crate::network::lists::ensure_builtin(
            state_dir,
            crate::network::lists::BUILTIN_DOH_NETWORKS,
        )?;
        let bytes = std::fs::read(&resolved.path)?;
        let entries = enclave_netpolicy::lists::snapshot::load(&bytes)?;
        let rules: Vec<_> = entries
            .iter()
            .filter_map(|entry| match &entry.kind {
                enclave_netpolicy::lists::parse::EntryKind::Cidr(rule) => Some(rule),
                _ => None,
            })
            .collect();
        Ok(addrs
            .iter()
            .map(|addr| rules.iter().any(|rule| rule.contains(*addr)))
            .collect())
    };
    match covered() {
        Ok(covered) => addrs
            .iter()
            .zip(covered)
            .filter(|(_, skip)| !skip)
            .map(|(addr, _)| *addr)
            .collect(),
        Err(error) => {
            tracing::warn!("doh coverage check failed, feeding all: {error:#}");
            addrs.to_vec()
        }
    }
}

/// Static networks behind the built-in DoH endpoints, in nft `addr/bits`
/// spelling split by family. Installed into the T1 doh sets at apply.
pub fn doh_network_elements(state_dir: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let resolved = crate::network::lists::ensure_builtin(
        state_dir,
        crate::network::lists::BUILTIN_DOH_NETWORKS,
    )?;
    let bytes = std::fs::read(&resolved.path)?;
    let entries = enclave_netpolicy::lists::snapshot::load(&bytes)?;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for entry in &entries {
        if let enclave_netpolicy::lists::parse::EntryKind::Cidr(rule) = &entry.kind {
            if rule.is_ipv6() {
                v6.push(rule.as_cidr());
            } else {
                v4.push(rule.as_cidr());
            }
        }
    }
    Ok((v4, v6))
}

/// Feed resolved DoH endpoint addresses into the workspace's T1 doh
/// sets. Same gating as policy insertions (generation, rate, capacity)
/// with fixed target sets: no rule attribution, since the matcher that
/// decided lives in `netd`, not the policy.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_insert_doh(
    gate: &mut InsertionGate,
    workspace_ip: IpAddr,
    generation: u64,
    name: &str,
    addrs: &[IpAddr],
    ttl_secs: u64,
    uncovered: &dyn Fn(&[IpAddr]) -> Vec<IpAddr>,
    lookup: &dyn Fn(IpAddr) -> Option<InsertTarget>,
    exec: InsertExec<'_>,
) -> (bool, Option<String>) {
    // Covered addresses admit without executing: they are already
    // protected permanently, and re-adding them with a TTL would
    // convert the static element into an expiring one.
    let fresh = uncovered(addrs);
    if fresh.is_empty() {
        return (true, None);
    }
    if fresh.len() > MAX_ADDRS_PER_REQUEST {
        return (false, Some(Refusal::Oversized.reason().to_string()));
    }
    if let Err(refusal) = gate.check_generation(workspace_ip, generation) {
        return (false, Some(refusal.reason().to_string()));
    }
    let Some(target) = lookup(workspace_ip) else {
        return (false, Some(Refusal::UnknownWorkspace.reason().to_string()));
    };
    if let Err(refusal) = gate.consume_rate(workspace_ip) {
        tracing::warn!("doh insertion rate exceeded for workspace {workspace_ip}");
        return (false, Some(refusal.reason().to_string()));
    }
    if let Err(refusal) = gate.check_cap(workspace_ip, fresh.len()) {
        if gate.capacity_event_due(workspace_ip) {
            publish_capacity_event(&target, InsertionGate::held(&gate.counts, workspace_ip));
        }
        return (false, Some(refusal.reason().to_string()));
    }
    let ttl = ttl_secs.clamp(1, MAX_INSERT_TTL_SECS);
    let comment = format!("{name} doh-feed");
    if let Err(error) = exec(target.pid, "doh_v4", "doh_v6", &fresh, ttl, &comment) {
        tracing::warn!("nft doh insertion for {workspace_ip} failed: {error:#}");
        return (false, Some(format!("nft insertion failed: {error:#}")));
    }
    gate.commit(workspace_ip, &fresh);
    (true, None)
}
