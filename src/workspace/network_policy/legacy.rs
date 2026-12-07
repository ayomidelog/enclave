use super::*;

pub fn set_workspace_network_policy(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    policy: &WorkspaceNetworkPolicy,
) -> Result<()> {
    crate::operation::check_cancelled()?;
    set_workspace_network_policy_committed(state_dir, sandbox_selector, workspace_selector, policy)
}

pub(crate) fn reapply_workspace_network_policy(
    workspace: &crate::workspace::WorkspaceMetadata,
) -> Result<()> {
    let policy = WorkspaceNetworkPolicy::read(Path::new(&workspace.workspace_path))?;
    if let Some(pid) = workspace.runtime_pid {
        policy.apply_replacing(pid)?;
    }
    Ok(())
}

pub(crate) fn set_workspace_network_policy_committed(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    policy: &WorkspaceNetworkPolicy,
) -> Result<()> {
    policy.validate()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    if policy_doc::read_doc(workspace_path)?.is_some() {
        bail!(
            "workspace '{workspace_selector}' has a new-model network policy; \
             remove it before setting a legacy policy"
        );
    }
    let project = crate::project::current();
    if let Ok(catalog) = crate::project::ProjectCatalog::load(state_dir) {
        catalog.network_ceiling(&project).check(policy)?;
    }
    let before = WorkspaceNetworkPolicy::read(workspace_path)
        .map(|previous| previous.digest())
        .unwrap_or_else(|_| "none".to_string());
    policy.write(workspace_path)?;
    crate::operation::set_audit_details(serde_json::json!({
        "policy_before": before,
        "policy_after": policy.digest(),
    }));
    crate::network::dns_proxy::invalidate_workspace(&metadata.id);
    if metadata.status.is_running() {
        if let Some(pid) = metadata.runtime_pid {
            if crate::network::nft::available() && crate::network::nft::requires_proxy(policy) {
                crate::network::dns_proxy::ensure_running(state_dir)?;
            }
            policy.apply_replacing(pid)?;
            provision_running_resolv_conf(state_dir, workspace_path, policy, pid)?;
        }
    }
    Ok(())
}

/// Point a running workspace's resolver at whichever legacy DNS owner
/// applies: the policy proxy, the woken monitor marker, or plain host
/// forwarding. New-model workspaces never reach this (their resolver is
/// part of the applied document).
pub(crate) fn provision_running_resolv_conf(
    state_dir: &Path,
    workspace_path: &Path,
    policy: &WorkspaceNetworkPolicy,
    pid: u32,
) -> Result<()> {
    let rootfs = PathBuf::from(format!("/proc/{pid}/root"));
    if crate::network::nft::available() && crate::network::nft::requires_proxy(policy) {
        crate::network::dns::provision_proxy_resolv_conf(
            &rootfs,
            crate::network::ipam::GATEWAY_IP,
        )?;
    } else if network_monitor_enabled(workspace_path) {
        // The marker slept while the proxy owned DNS; wake it now.
        crate::network::netd::ensure_running(state_dir)?;
        crate::network::dns::provision_netd_resolv_conf(&rootfs, crate::network::ipam::NETD_IP)?;
    } else {
        crate::network::dns::provision_resolv_conf(&rootfs)?;
    }
    Ok(())
}
