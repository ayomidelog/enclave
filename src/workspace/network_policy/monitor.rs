use super::*;

/// Marker selecting the monitor resolver. Presence opts the workspace
/// into `netd` monitor DNS; the legacy proxy takes precedence when its
/// policy engages, and then the marker sleeps until the proxy is gone.
pub(crate) fn monitor_marker_path(workspace_path: &Path) -> PathBuf {
    workspace_path.join("netpolicy-monitor")
}

pub(crate) fn network_monitor_enabled(workspace_path: &Path) -> bool {
    monitor_marker_path(workspace_path).is_file()
}

/// Opt a workspace into (`on`) or out of monitor DNS. Enabling starts
/// `netd` first and points live resolvers at it only once it is ready, so
/// DNS never points at a resolver that is not up. Refuses workspaces the
/// legacy proxy serves: one resolver owns `resolv.conf`, and enforcement
/// beats observation.
pub(crate) fn set_network_monitor(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    on: bool,
) -> Result<serde_json::Value> {
    crate::operation::check_cancelled()?;
    let metadata =
        crate::workspace::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
    if policy_doc::read_doc(workspace_path)?.is_some() {
        bail!(
            "workspace '{workspace_selector}' has a new-model network policy; \
             change its mode instead of toggling the legacy monitor marker"
        );
    }
    let before = network_monitor_enabled(workspace_path);
    if on {
        let policy = WorkspaceNetworkPolicy::read(workspace_path)?;
        if crate::network::nft::available() && crate::network::nft::requires_proxy(&policy) {
            anyhow::bail!(
                "workspace '{workspace_selector}' is served by the legacy policy DNS proxy; \
                 remove its egress policy before enabling monitor mode"
            );
        }
        crate::network::netd::ensure_running(state_dir)?;
        std::fs::write(monitor_marker_path(workspace_path), "on\n")?;
        if let Some(pid) = metadata
            .runtime_pid
            .filter(|_| metadata.status.is_running())
        {
            let rootfs = PathBuf::from(format!("/proc/{pid}/root"));
            crate::network::dns::provision_netd_resolv_conf(
                &rootfs,
                crate::network::ipam::NETD_IP,
            )?;
        }
    } else {
        let _ = std::fs::remove_file(monitor_marker_path(workspace_path));
        if let Some(pid) = metadata
            .runtime_pid
            .filter(|_| metadata.status.is_running())
        {
            let rootfs = PathBuf::from(format!("/proc/{pid}/root"));
            crate::network::dns::provision_resolv_conf(&rootfs)?;
        }
    }
    crate::operation::set_audit_details(serde_json::json!({
        "monitor_before": before,
        "monitor_after": on,
    }));
    Ok(serde_json::json!({
        "monitor": on,
        "resolver": if on {
            crate::network::ipam::NETD_IP
        } else {
            "default"
        },
        "running": metadata.status.is_running(),
    }))
}
