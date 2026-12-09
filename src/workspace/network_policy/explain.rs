use super::*;

/// One hypothetical request to explain: target plus optional method,
/// port, IP, and tier, mirroring the global explain parameters.
pub struct ExplainRequest<'a> {
    pub target: &'a str,
    pub method: Option<&'a str>,
    pub port: Option<u16>,
    pub ip: Option<IpAddr>,
    pub tier: Option<&'a str>,
}

/// Explain a hypothetical request against the workspace's live policy:
/// stored document plus governance, compiled, with pinned list
/// snapshots loaded as real matchers. Needs a stored document; a
/// legacy-only workspace has nothing the engine can evaluate.
pub fn explain_netpolicy_request(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    request: &ExplainRequest<'_>,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    let doc = policy_doc::read_doc(workspace_path)?.ok_or_else(|| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyInvalid,
            format!(
                "workspace '{workspace_selector}' has no new-model network policy to explain against"
            ),
        )
    })?;
    let mut resolved = doc.bundle.clone();
    let governance = crate::network::layers::governance_for_workspace(state_dir, workspace_path)?;
    crate::network::layers::merge_governance(
        state_dir,
        &mut resolved,
        &governance.project,
        governance.template.as_ref(),
    )?;
    crate::network::profiles::expand_profiles(state_dir, &mut resolved)?;
    crate::network::lists::rewrite_refs_to_exact(state_dir, &mut resolved)?;
    let compiled = policy_doc::compile_for_apply(resolved, AdminFlags::default())?;
    let store = load_pinned_snapshots(state_dir, &compiled.policy)?;
    let ctx = enclave_netpolicy::decide::request_ctx(
        request.target,
        request.method,
        request.port,
        request.ip,
        request.tier,
    )
    .map_err(|error| {
        crate::error::coded(crate::error::ErrorCode::InvalidRequest, error.to_string())
    })?;
    let decision = decide(&compiled.policy, &ctx, &store);
    Ok(serde_json::json!({
        "decision": decision,
        "policy_digest": compiled.report.digest,
        "generation": doc.generation,
    }))
}

/// Load every pinned list snapshot a compiled policy references into
/// a matcher store. Unresolvable pins fail like apply: explain runs
/// the same policy the kernel enforces, never a list-less shadow.
pub(crate) fn load_pinned_snapshots(
    state_dir: &Path,
    policy: &enclave_netpolicy::policy::Policy,
) -> Result<enclave_netpolicy::lists::SnapshotStore> {
    use anyhow::Context;
    let store = enclave_netpolicy::lists::SnapshotStore::new();
    let mut refs = std::collections::BTreeSet::new();
    for layer in policy.layers.values() {
        for list in &layer.lists {
            refs.insert(list.reference.clone());
        }
    }
    for reference in refs {
        let (name, version) =
            crate::network::lists::split_reference(&reference).ok_or_else(|| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    format!("malformed list reference '{reference}'"),
                )
            })?;
        let resolved =
            crate::network::lists::resolve(state_dir, &name, &version).map_err(|error| {
                crate::error::coded(
                    crate::error::ErrorCode::NetworkPolicyInvalid,
                    format!("stored policy no longer resolves: {error:#}"),
                )
            })?;
        let bytes = std::fs::read(&resolved.path)
            .with_context(|| format!("failed to read {}", resolved.path.display()))?;
        let entries = enclave_netpolicy::lists::snapshot::load(&bytes).map_err(|error| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("stored list '{reference}' unreadable: {error}"),
            )
        })?;
        let snapshot = enclave_netpolicy::lists::Snapshot::build(&entries).map_err(|error| {
            crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyInvalid,
                format!("stored list '{reference}' unusable: {error}"),
            )
        })?;
        store.install(&name, &version, snapshot);
    }
    Ok(store)
}
