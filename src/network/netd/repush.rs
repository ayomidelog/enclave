use super::*;

/// Daemon boot: live runtimes keep their kernel state (T1 sets survive),
/// but `netd` died with the old daemon. Respawn supervision — whose spawn
/// path repushes — when any live workspace holds a document; otherwise
/// leave supervision lazy. A failure only warns: the next policy write
/// spawns supervision anyway.
pub(crate) fn repush_at_startup(state_dir: &Path) {
    if collect_push_list(state_dir).is_empty() {
        return;
    }
    if let Err(error) = ensure_running(state_dir) {
        tracing::warn!("netd respawn at startup failed; policies repush on next write: {error:#}");
    }
}

/// Re-push every live workspace's policy to a fresh generation.
///
/// A restarted `netd` comes back with an empty table, which would forward
/// unfiltered until the next policy change. Only workspaces that are
/// running with a verified-live runtime re-push: a stopped workspace's
/// address may already belong to someone else, and pushing its document
/// would enforce a dead policy on a live stranger.
pub(crate) fn repush_all_policies(state_dir: &Path) {
    for (workspace_ip, name, pid, starttime, doc) in collect_push_list(state_dir) {
        push_resolved_policy(state_dir, workspace_ip, name, pid, starttime, &doc);
    }
}

/// Re-push every live policy that follows `name@channel`, after a feed
/// moved the channel. The kernel ruleset needs no touch: list sets
/// are index-addressed, so a channel move changes neither the script
/// nor its digest — only `netd` needs the new snapshot and the
/// re-resolved pins.
pub(crate) fn reapply_list_consumers(state_dir: &Path, name: &str, channel: &str) {
    let reference = format!("{name}@{channel}");
    for (workspace_ip, name, pid, starttime, doc) in collect_push_list(state_dir) {
        let follows = doc
            .bundle
            .layers
            .values()
            .any(|layer| layer.lists.iter().any(|list| list.reference == reference));
        if follows {
            push_resolved_policy(state_dir, workspace_ip, name, pid, starttime, &doc);
        }
    }
}

/// Resolve channels, install snapshots, and push one workspace's
/// policy. Unresolvable references skip the workspace loudly rather
/// than enforcing it half-gated. One fresh-collect retry covers a
/// lost push race (a concurrent apply landed a newer generation, or a
/// channel moved mid-push): the retry re-reads the document and
/// re-resolves, so it converges instead of warning on stale state.
fn push_resolved_policy(
    state_dir: &Path,
    workspace_ip: IpAddr,
    workspace_name: String,
    pid: u32,
    starttime: Option<u64>,
    doc: &crate::network::policy_doc::PolicyDocument,
) {
    if try_push_resolved(state_dir, workspace_ip, workspace_name, pid, starttime, doc).is_ok() {
        return;
    }
    let fresh = collect_push_list(state_dir)
        .into_iter()
        .find(|(ip, _, _, _, _)| *ip == workspace_ip);
    let Some((ip, name, pid, starttime, doc)) = fresh else {
        tracing::warn!("policy repush to {workspace_ip} failed and the workspace is gone");
        return;
    };
    if let Err(error) = try_push_resolved(state_dir, ip, name, pid, starttime, &doc) {
        tracing::error!("policy repush to {workspace_ip} failed: {error}");
    }
}

/// One resolve-install-push attempt, with the failure reason.
fn try_push_resolved(
    state_dir: &Path,
    workspace_ip: IpAddr,
    workspace_name: String,
    pid: u32,
    starttime: Option<u64>,
    doc: &crate::network::policy_doc::PolicyDocument,
) -> Result<(), String> {
    let mut resolved = doc.bundle.clone();
    let governance = crate::network::layers::governance_for_ip(state_dir, workspace_ip)
        .map_err(|error| format!("governance unresolvable: {error:#}"))?;
    crate::network::layers::merge_governance(
        state_dir,
        &mut resolved,
        &governance.project,
        governance.template.as_ref(),
    )
    .map_err(|error| format!("governance unresolvable: {error:#}"))?;
    crate::network::profiles::expand_profiles(state_dir, &mut resolved)
        .map_err(|error| format!("profiles unresolvable: {error:#}"))?;
    crate::network::lists::rewrite_refs_to_exact(state_dir, &mut resolved)
        .map_err(|error| format!("lists unresolvable: {error:#}"))?;
    let compiled = enclave_netpolicy::compiler::compile(resolved.clone(), AdminFlags::default())
        .map_err(|error| format!("stored policy no longer compiles: {error}"))?;
    let rule_ids = crate::network::nftgen::rule_ids_in_order(&compiled.policy);
    let list_ids = crate::network::nftgen::list_ids_in_order(&compiled.policy);
    // Snapshots before the push, like the apply path; a repush that
    // cannot install skips the workspace loudly rather than
    // enforcing it half-gated.
    ensure_policy_snapshots(state_dir, &compiled.policy)
        .map_err(|error| format!("lists not installed: {error:#}"))?;
    let doh = ensure_doh_builtin(state_dir)
        .map_err(|error| format!("doh builtin not installed: {error:#}"))?;
    // The apply path probes once for the ruleset and the push
    // together; the repush honors the same probe so a fresh `netd`
    // never disagrees with the installed ruleset about v6.
    let ipv6_egress = crate::network::veth::ipv6_egress_available(pid);
    set_policy(
        state_dir,
        workspace_ip,
        workspace_name,
        doc.generation,
        resolved,
        AdminFlags::default(),
        ipv6_egress,
        rule_ids,
        list_ids,
        Some((pid, starttime)),
        Some(doh),
    )
    .map_err(|error| format!("{error:#}"))
}

/// Workspaces owed a push: documented, running, and runtime-verified.
#[allow(clippy::type_complexity)]
pub(crate) fn collect_push_list(
    state_dir: &Path,
) -> Vec<(
    IpAddr,
    String,
    u32,
    Option<u64>,
    crate::network::policy_doc::PolicyDocument,
)> {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                let Some(pid) = workspace.runtime_pid else {
                    continue;
                };
                if !workspace.status.is_running() {
                    continue;
                }
                if !crate::workspace::session_process_matches(
                    pid,
                    workspace.runtime_starttime_ticks,
                ) {
                    continue;
                }
                let Some(ip) = workspace
                    .assigned_ip
                    .as_deref()
                    .and_then(|ip| ip.parse::<IpAddr>().ok())
                else {
                    continue;
                };
                found.push((
                    ip,
                    workspace.name.clone(),
                    pid,
                    workspace.runtime_starttime_ticks,
                    workspace.workspace_path.clone(),
                ));
            }
        }
        Ok(found)
    });
    let mut push = Vec::new();
    for (ip, name, pid, starttime, workspace_path) in found.unwrap_or_default() {
        match crate::network::policy_doc::read_doc(Path::new(&workspace_path)) {
            Ok(Some(doc)) => push.push((ip, name, pid, starttime, doc)),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!("skipping unreadable policy for {ip}: {error:#}");
            }
        }
    }
    push
}
