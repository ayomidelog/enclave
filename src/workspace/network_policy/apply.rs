use super::*;

/// Apply the stored document: compile, render, atomic swap, push to
/// `netd`, revoke narrowed flows, record. Stopped workspaces record the
/// intent; the start hook installs it.
pub(crate) fn apply_netpolicy_doc(
    state_dir: &Path,
    metadata: &crate::workspace::WorkspaceMetadata,
    doc: &policy_doc::PolicyDocument,
) -> Result<serde_json::Value> {
    let running = metadata.status.is_running();
    apply_netpolicy_to_target(
        state_dir,
        ApplyTarget {
            workspace_path: PathBuf::from(&metadata.workspace_path),
            workspace_name: metadata.name.clone(),
            pid: metadata.runtime_pid.filter(|_| running),
            runtime_starttime_ticks: metadata.runtime_starttime_ticks.filter(|_| running),
            assigned_ip: metadata.assigned_ip.clone(),
            running,
            fresh: false,
            rootfs_path: None,
        },
        doc,
    )
}

/// Fully re-apply every documented workspace whose policy includes
/// `profile`, after the profile was replaced. Unlike channel moves
/// (which preserve reference counts), a profile edit can add or drop
/// allow-lists, so `netd`-only repushes would misalign list-set
/// indices — the kernel ruleset re-renders too. Stopped workspaces
/// record intent through the same path applies use; failures log per
/// workspace and never fail the profile write as a whole.
pub(crate) fn reapply_profile_consumers(state_dir: &Path, profile: &str) {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for entry in registry.sandboxes.values() {
            for meta in entry.workspaces.values() {
                let Ok(Some(doc)) = policy_doc::read_doc(Path::new(&meta.workspace_path)) else {
                    continue;
                };
                let includes = doc
                    .bundle
                    .layers
                    .values()
                    .any(|layer| layer.profiles.iter().any(|name| name == profile));
                if includes {
                    found.push((meta.clone(), doc));
                }
            }
        }
        Ok(found)
    });
    for (meta, doc) in found.unwrap_or_default() {
        if let Err(error) = apply_netpolicy_doc(state_dir, &meta, &doc) {
            tracing::warn!(
                "profile '{profile}' re-apply to {}/{} failed: {error:#}",
                meta.sandbox_id,
                meta.name,
            );
        }
    }
}

/// Fully re-apply every documented workspace after the system layer
/// changed. Governance joins before expansion and compilation, so the
/// kernel ruleset re-renders everywhere; failures log per workspace
/// and never fail the layer write as a whole.
pub(crate) fn reapply_all_documented(state_dir: &Path) {
    reapply_all_documented_count(state_dir);
}

/// Re-apply documented workspaces of one project (project-layer
/// writes ride this); other projects keep running untouched.
pub(crate) fn reapply_project_documented(state_dir: &Path, project: &str) {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for entry in registry.sandboxes.values() {
            if crate::project::sandbox_project(&entry.metadata) != project {
                continue;
            }
            for meta in entry.workspaces.values() {
                let Ok(Some(doc)) = policy_doc::read_doc(Path::new(&meta.workspace_path)) else {
                    continue;
                };
                found.push((meta.clone(), doc));
            }
        }
        Ok(found)
    });
    for (meta, doc) in found.unwrap_or_default() {
        if let Err(error) = apply_netpolicy_doc(state_dir, &meta, &doc) {
            tracing::warn!(
                "project layer re-apply to {}/{} failed: {error:#}",
                meta.sandbox_id,
                meta.name,
            );
        }
    }
}

/// Re-apply every documented workspace (system-layer changes ride
/// this), returning how many hold a document. Re-apply is attempted
/// for each; per-workspace failures warn and the rest converge.
pub(crate) fn reapply_all_documented_count(state_dir: &Path) -> usize {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for entry in registry.sandboxes.values() {
            for meta in entry.workspaces.values() {
                let Ok(Some(doc)) = policy_doc::read_doc(Path::new(&meta.workspace_path)) else {
                    continue;
                };
                found.push((meta.clone(), doc));
            }
        }
        Ok(found)
    });
    let found = found.unwrap_or_default();
    let count = found.len();
    for (meta, doc) in found {
        if let Err(error) = apply_netpolicy_doc(state_dir, &meta, &doc) {
            tracing::warn!(
                "system layer re-apply to {}/{} failed: {error:#}",
                meta.sandbox_id,
                meta.name,
            );
        }
    }
    count
}

pub(crate) fn apply_netpolicy_to_target(
    state_dir: &Path,
    target: ApplyTarget,
    doc: &policy_doc::PolicyDocument,
) -> Result<serde_json::Value> {
    let workspace = target.workspace_name.clone();
    let workspace_path = target.workspace_path.clone();
    let old = policy_doc::read_applied(&workspace_path).ok().flatten();
    let result = apply_inner(state_dir, target, doc);
    emit_apply_outcome(
        state_dir,
        &workspace_path,
        &workspace,
        doc,
        old.as_ref(),
        &result,
    );
    result
}

/// Publish the apply outcome: applied/failed always, mode-changed when
/// the installed mode moved, flows-revoked when revocation cut flows.
/// Silent without a broker (CLI and test paths never install one).
fn emit_apply_outcome(
    state_dir: &Path,
    workspace_path: &Path,
    workspace: &str,
    doc: &policy_doc::PolicyDocument,
    old: Option<&policy_doc::AppliedPolicy>,
    result: &Result<serde_json::Value>,
) {
    let Some(broker) = crate::network::event_broker() else {
        return;
    };
    let sandbox = sandbox_for_workspace(state_dir, workspace_path);
    match result {
        Ok(report) => {
            broker.publish(
                enclave_protocol::EventType::NetworkPolicyApplied,
                sandbox.clone(),
                Some(workspace.to_string()),
                None,
                serde_json::json!({
                    "generation": report.get("generation"),
                    "backend": report.get("backend"),
                    "mode": doc.bundle.mode,
                    "flows_revoked": report.get("flows_revoked"),
                }),
            );
            if let Some(old) = old {
                if old.mode != doc.bundle.mode {
                    broker.publish(
                        enclave_protocol::EventType::NetworkModeChanged,
                        sandbox.clone(),
                        Some(workspace.to_string()),
                        None,
                        serde_json::json!({
                            "from": old.mode,
                            "to": doc.bundle.mode,
                        }),
                    );
                }
            }
            if report
                .get("flows_revoked")
                .and_then(|value| value.as_u64())
                .unwrap_or(0)
                > 0
            {
                broker.publish(
                    enclave_protocol::EventType::NetworkFlowsRevoked,
                    sandbox,
                    Some(workspace.to_string()),
                    None,
                    serde_json::json!({ "count": report.get("flows_revoked") }),
                );
            }
        }
        Err(error) => {
            broker.publish(
                enclave_protocol::EventType::NetworkPolicyApplyFailed,
                sandbox,
                Some(workspace.to_string()),
                None,
                serde_json::json!({ "error": format!("{error:#}") }),
            );
        }
    }
}

/// Resolve a workspace path to its sandbox name through the registry.
pub(crate) fn sandbox_for_workspace(state_dir: &Path, workspace_path: &Path) -> Option<String> {
    let wanted = workspace_path.to_string_lossy();
    crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.workspace_path == wanted {
                    hit = Some(sandbox.metadata.name.clone());
                    break;
                }
            }
        }
        Ok(hit)
    })
    .ok()?
}
