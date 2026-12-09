use super::*;

/// Snapshot the old dynamic sets as address-to-names attribution for
/// revocation: a flow dies when ANY name that admitted its address now
/// denies it (shared IPs fail closed; survivors re-resolve
/// transparently).
pub(crate) fn snapshot_attribution(
    workspace_path: &Path,
    pid: u32,
) -> Result<HashMap<IpAddr, Vec<String>>> {
    let mut attribution: HashMap<IpAddr, Vec<String>> = HashMap::new();
    let old = policy_doc::read_applied(workspace_path)?;
    let mut sets = vec![crate::network::nftgen::insertion_sets(None)];
    if let Some(old) = old {
        for index in 0..old.rule_ids.len() {
            sets.push(crate::network::nftgen::insertion_sets(Some(index)));
        }
        for index in 0..old.list_ids.len() {
            sets.push(crate::network::nftgen::list_insertion_sets(index));
        }
    }
    for (set_v4, set_v6) in &sets {
        for set in [set_v4, set_v6] {
            for element in crate::network::nft::list_set_elements(pid, set)? {
                let names = attribution.entry(element.addr).or_default();
                if let Some(comment) = element.comment.as_deref() {
                    // Comments render as "name rule-id"; the name is the
                    // first token (domains never contain spaces).
                    if let Some((name, _)) = comment.split_once(' ') {
                        if !names.contains(&name.to_string()) {
                            names.push(name.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(attribution)
}

/// Whether the workspace netns still exists behind `pid`.
pub(crate) fn workspace_netns_alive(pid: u32) -> bool {
    std::fs::metadata(format!("/proc/{pid}/ns/net")).is_ok()
}

/// The revocation predicate: condemn an address when ANY name that
/// admitted it now denies it (fail closed for shared IPs). Unattributed
/// addresses (pre-policy flows, monitor-to-enforce transitions) condemn
/// under default-deny — survivors re-resolve transparently — and decide
/// on the address alone under default-allow, where unknowns keep the
/// flow and only matching CIDR denies kill it.
pub(crate) fn revoke_condemned<'a>(
    policy: &'a enclave_netpolicy::policy::Policy,
    lists: &'a enclave_netpolicy::lists::SnapshotStore,
    attribution: &'a HashMap<IpAddr, Vec<String>>,
    host_local_allowed: bool,
) -> impl Fn(IpAddr) -> bool + Sync + 'a {
    move |addr| match attribution.get(&addr) {
        Some(names) if !names.is_empty() => names.iter().any(|name| {
            decide_for_revocation(
                policy,
                lists,
                normalize_name(name).ok(),
                addr,
                host_local_allowed,
            )
        }),
        _ => {
            policy.effective_default() == DefaultAction::Deny
                || decide_for_revocation(policy, lists, None, addr, host_local_allowed)
        }
    }
}

fn decide_for_revocation(
    policy: &enclave_netpolicy::policy::Policy,
    lists: &enclave_netpolicy::lists::SnapshotStore,
    name: Option<enclave_netpolicy::name::NormalizedName>,
    addr: IpAddr,
    host_local_allowed: bool,
) -> bool {
    let ctx = RequestCtx {
        tier: Tier::T1,
        protocol: None,
        dst_ip: Some(addr),
        dst_port: None,
        name,
        url: None,
        method: None,
        host_local_allowed,
    };
    // Judge against the pinned snapshots netd enforces with, never an empty
    // matcher: a list-admitted flow decided list-less reads as denied and
    // would be killed on every apply.
    decide(policy, &ctx, lists).verdict == Verdict::Deny
}
