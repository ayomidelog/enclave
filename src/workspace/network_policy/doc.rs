use super::*;

/// Store a new-model policy document and apply it live.
///
/// Refuses workspaces with an enforcing legacy policy: two enforcements
/// must never stack silently in either direction (setting a legacy
/// policy over a document refuses symmetrically).
pub fn set_netpolicy_doc(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    bundle: RawPolicyBundle,
    preset: Option<PresetRef>,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    if WorkspaceNetworkPolicy::read(workspace_path)?.requires_rules() {
        bail!(
            "workspace '{workspace_selector}' has an enforcing legacy network policy; \
             remove it before setting a new-model policy"
        );
    }
    let before = policy_doc::read_doc(workspace_path)?
        .map(|doc| doc.generation.to_string())
        .unwrap_or_else(|| "none".to_string());
    let doc = policy_doc::store_doc(
        state_dir,
        workspace_path,
        bundle,
        preset,
        AdminFlags::default(),
    )?;
    let report = apply_netpolicy_doc(state_dir, &metadata, &doc)?;
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": before,
        "policy_after": report.get("generation"),
    }));
    Ok(report)
}

/// Validate a candidate bundle for the workspace without storing:
/// workspace-layer restriction plus the full governed pipeline, as a
/// report (`valid`, digest, diagnostics). The workspace must exist;
/// nothing is written.
pub fn validate_netpolicy_candidate(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    bundle: RawPolicyBundle,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    for layer in bundle.layers.keys() {
        if !matches!(layer, enclave_netpolicy::policy::Layer::Workspace) {
            return Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("layer '{layer:?}' is governed by layer APIs, not the workspace document"),
            ));
        }
    }
    let governance = crate::network::layers::governance_for_workspace(
        state_dir,
        Path::new(&metadata.workspace_path),
    )?;
    let mut report = policy_doc::validate_bundle(
        &bundle,
        state_dir,
        &governance.project,
        governance.template.as_ref(),
    );
    report["workspace"] = serde_json::Value::String(metadata.name.clone());
    Ok(report)
}

/// Drop the new-model document and revert the workspace to the legacy
/// model: enforcement lifts (the old policy, if any, reinstalls), the
/// `netd` entry leaves, and resolv.conf returns to legacy selection.
pub fn clear_netpolicy_doc(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let removed = policy_doc::clear_doc(workspace_path)?;
    if let Some(ip) = metadata
        .assigned_ip
        .as_deref()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
    {
        crate::network::netd::remove_policy(ip);
    }
    if metadata.status.is_running() {
        if let Some(pid) = metadata.runtime_pid {
            let legacy = WorkspaceNetworkPolicy::read(workspace_path)?;
            if legacy.requires_rules() {
                legacy.apply_replacing(pid)?;
            } else if crate::network::nft::available() {
                crate::network::nft::remove(pid)?;
            }
            provision_running_resolv_conf(state_dir, workspace_path, &legacy, pid)?;
        }
    }
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": removed.map(|doc| doc.generation.to_string()).unwrap_or_else(|| "none".to_string()),
        "policy_after": "none",
    }));
    Ok(serde_json::json!({"cleared": true, "running": metadata.status.is_running()}))
}

/// Read-modify-write one stored document: load (requiring it), mutate the
/// bundle, store (validating and bumping the generation), and apply live.
/// Preset provenance survives mutation: it records where the document came
/// from, not byte-equality with the preset.
pub(crate) fn mutate_netpolicy_doc(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    what: &str,
    mutate: impl FnOnce(&mut RawPolicyBundle) -> Result<()>,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let existing = policy_doc::read_doc(workspace_path)?.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            format!(
                "workspace '{workspace_selector}' has no new-model network policy; set one before {what}"
            ),
        )
    })?;
    let mut bundle = existing.bundle.clone();
    mutate(&mut bundle)?;
    let doc = policy_doc::store_doc(
        state_dir,
        workspace_path,
        bundle,
        existing.preset.clone(),
        AdminFlags::default(),
    )?;
    let report = apply_netpolicy_doc(state_dir, &metadata, &doc)?;
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": existing.generation.to_string(),
        "policy_after": report.get("generation"),
    }));
    Ok(report)
}
