use super::*;

/// Save a named policy set for later atomic switching. The bundle
/// validates on save, so `use` only ever swaps in good documents.
pub fn save_netpolicy_profile(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    name: &str,
    bundle: RawPolicyBundle,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let profile = policy_doc::save_profile(
        state_dir,
        workspace_path,
        name,
        bundle,
        AdminFlags::default(),
    )?;
    crate::operation::set_audit_details(serde_json::json!({ "profile": name }));
    Ok(serde_json::json!({
        "profile": profile.name,
        "saved_at": profile.saved_at,
    }))
}

/// Atomically swap the workspace to a saved policy set: the stored
/// document becomes the profile's bundle (generation bumped) and
/// enforcement follows, exactly as if it had been set directly.
pub fn use_netpolicy_profile(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    name: &str,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let profile = policy_doc::read_profile(workspace_path, name)?.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::NotFound,
            format!("workspace '{workspace_selector}' has no network profile '{name}'"),
        )
    })?;
    let mut report = set_netpolicy_doc(
        state_dir,
        sandbox_selector,
        workspace_selector,
        profile.bundle,
        None,
    )?;
    report["profile"] = serde_json::Value::String(name.to_string());
    Ok(report)
}

/// Template drift for the network get response: the pinned template
/// version vs the newest stored, plus whether the pinned version's
/// content moved under its digest. Null when the workspace came from
/// no template. Drift never merges: applies pin the recorded version.
pub(crate) fn template_network_drift(
    state_dir: &Path,
    metadata: &crate::workspace::WorkspaceMetadata,
) -> serde_json::Value {
    let Some(reference) = metadata.template.as_ref() else {
        return serde_json::Value::Null;
    };
    let latest = crate::workspace::resolve_template_version(state_dir, &reference.name, "*", None)
        .map(|(_, version)| version)
        .unwrap_or_default();
    let digest_moved =
        crate::workspace::get_template(state_dir, &reference.name, &reference.version, None)
            .map(|manifest| {
                !reference.digest.is_empty()
                    && crate::workspace::manifest_digest(&manifest) != reference.digest
            })
            .unwrap_or(false);
    serde_json::json!({
        "template": reference.name,
        "pinned": reference.version,
        "latest": latest,
        "drifted": !latest.is_empty() && latest != reference.version,
        "digest_moved": digest_moved,
    })
}
