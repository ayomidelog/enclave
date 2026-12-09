use super::*;

/// Push one workspace's enforcing policy to `netd`, starting supervision
/// when needed. The caller pre-compiles the bundle (the apply path does):
/// `netd` recompiles with the same flags and enforces what it compiled.
/// Records the generation so insertions from anything older refuse.
#[allow(clippy::too_many_arguments)]
pub fn set_policy(
    state_dir: &Path,
    workspace_ip: IpAddr,
    workspace_name: String,
    generation: u64,
    bundle: RawPolicyBundle,
    admin: AdminFlags,
    ipv6_egress: bool,
    rule_ids: Vec<String>,
    list_ids: Vec<String>,
    runtime: Option<(u32, Option<u64>)>,
    doh: Option<String>,
) -> Result<()> {
    ensure_running(state_dir)?;
    let (runtime_pid, runtime_starttime_ticks) = runtime.unzip();
    // Check, send, and record under one gate guard: concurrent pushes
    // serialize, and a stale loser refuses instead of regressing the
    // table. Lock order is gate-then-control everywhere (the pump
    // already nests them that way), so this cannot deadlock.
    let mut gate = gate_lock();
    if let Err(refusal) = gate.check_push(workspace_ip, generation) {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyApplyFailed,
            format!(
                "stale policy push for {workspace_ip} refused: {}",
                refusal.reason()
            ),
        ));
    }
    let url_hosts = bundle_url_hosts(&bundle);
    // Pin the runtime netns for privileged dials before the push goes
    // live: the pid and starttime are the daemon's own metadata, so a
    // failed pin means a dead runtime and dials refuse until re-push.
    let netns = runtime_pid.and_then(|pid| {
        match enclave_netd::enforce::pin_netns(pid, runtime_starttime_ticks.flatten()) {
            Ok(file) => Some(Arc::new(file)),
            Err(error) => {
                // Without the log, later privileged dials fail with a
                // generic no-live-workspace error and the pin root cause
                // (dead runtime vs pid reuse) is invisible.
                tracing::warn!(
                    "failed to pin netns for {workspace_ip} pid {pid}                      starttime {runtime_starttime_ticks:?}: {error}"
                );
                None
            }
        }
    });
    let project = resolve_project(state_dir, workspace_ip);
    let ca_dir = crate::project::project_root(state_dir, &project);
    send_op(&DaemonToNetd::SetPolicy {
        workspace_ip,
        workspace_name,
        generation,
        bundle,
        admin,
        ipv6_egress,
        host_local_allowed: crate::network::allow_host_local(),
        runtime_pid,
        runtime_starttime_ticks: runtime_starttime_ticks.flatten(),
        doh,
        ca_dir: Some(ca_dir),
    })?;
    gate.set_applied(
        workspace_ip,
        AppliedInfo {
            generation,
            rule_ids,
            list_ids,
            url_hosts,
            project,
            netns,
        },
    );
    gate.state_dir = Some(state_dir.to_path_buf());
    drop(gate);
    refresh_issuer_union();
    Ok(())
}

/// Drop one workspace's policy from `netd` and the insertion gate. The
/// gate clears first, so insertions stop admitting even when `netd` is
/// already gone; a send failure then only logs, because a restarted `netd`
/// comes back with an empty table anyway.
pub fn remove_policy(workspace_ip: IpAddr) {
    gate_lock().clear(workspace_ip);
    if let Err(error) = send_op(&DaemonToNetd::RemovePolicy { workspace_ip }) {
        tracing::debug!("netd policy removal for {workspace_ip} did not send: {error:#}");
    }
    refresh_issuer_union();
}
