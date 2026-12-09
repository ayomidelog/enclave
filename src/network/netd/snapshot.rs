use super::*;

/// Install one resolved snapshot into `netd`, waiting for its ack.
/// Fails closed (timeout or refusal) so applies never go live
/// half-gated on lists.
pub fn install_snapshot(
    state_dir: &Path,
    resolved: &crate::network::lists::ResolvedSnapshot,
) -> Result<()> {
    ensure_running(state_dir)?;
    let (id, receiver) = {
        let mut waits = snapshot_waits_lock();
        let id = waits.next_id;
        waits.next_id += 1;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        waits.pending.insert(id, sender);
        (id, receiver)
    };
    if let Err(error) = send_op(&DaemonToNetd::SnapshotInstall {
        id,
        name: resolved.name.clone(),
        version: resolved.version.clone(),
        path: resolved.path.clone(),
        digest: resolved.digest.clone(),
        entry_count: resolved.entry_count as u64,
    }) {
        complete_snapshot_install(id, Err("control write failed".to_string()));
        return Err(error);
    }
    match receiver.recv_timeout(SNAPSHOT_INSTALL_TIMEOUT) {
        Ok(Ok(())) => {
            let hosts = snapshot_url_hosts(&resolved.path);
            let mut gate = gate_lock();
            gate.snapshots
                .insert((resolved.name.clone(), resolved.version.clone()), hosts);
            gate.state_dir = Some(state_dir.to_path_buf());
            drop(gate);
            refresh_issuer_union();
            Ok(())
        }
        Ok(Err(error)) => Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyApplyFailed,
            format!(
                "snapshot {}@{} refused by enclave-netd: {error}",
                resolved.name, resolved.version
            ),
        )),
        Err(_) => {
            complete_snapshot_install(id, Err("install timed out".to_string()));
            Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyApplyFailed,
                format!(
                    "snapshot {}@{} install timed out",
                    resolved.name, resolved.version
                ),
            ))
        }
    }
}

/// Ensure every list a compiled policy references is installed in
/// `netd`: resolve each reference against the store, then install
/// with ack. Fails the apply closed on the first miss.
pub fn ensure_policy_snapshots(
    state_dir: &Path,
    policy: &enclave_netpolicy::policy::Policy,
) -> Result<()> {
    for layer in policy.layers.values() {
        for list in &layer.lists {
            let (name, reference) = crate::network::lists::split_reference(&list.reference)
                .ok_or_else(|| {
                    crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!("malformed list reference '{}'", list.reference),
                    )
                })?;
            let resolved =
                crate::network::lists::resolve(state_dir, &name, &reference).map_err(|error| {
                    crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!(
                            "unresolvable list reference '{}': {error:#}",
                            list.reference
                        ),
                    )
                })?;
            install_snapshot(state_dir, &resolved)?;
        }
    }
    Ok(())
}

/// Drop deleted list versions from `netd`'s store. Fire-and-forget
/// like policy removal: a `netd` that is down has nothing to drop,
/// and callers only name versions no live policy references.
pub fn remove_snapshots(name: &str, versions: &[String]) {
    for version in versions {
        if let Err(error) = send_op(&DaemonToNetd::SnapshotRemove {
            name: name.to_string(),
            version: version.clone(),
        }) {
            tracing::debug!("snapshot removal for {name}@{version} did not send: {error:#}");
        }
        gate_lock()
            .snapshots
            .remove(&(name.to_string(), version.clone()));
    }
    refresh_issuer_union();
}
