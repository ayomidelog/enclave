use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::network::policy::WorkspaceNetworkPolicy;

pub fn set_workspace_network_policy(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    policy: &WorkspaceNetworkPolicy,
) -> Result<()> {
    crate::operation::check_cancelled()?;
    set_workspace_network_policy_committed(state_dir, sandbox_selector, workspace_selector, policy)
}

pub fn network_summary(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
) -> Result<serde_json::Value> {
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let policy = WorkspaceNetworkPolicy::read(Path::new(&metadata.workspace_path))?;
    let backend = if crate::network::nft::available() {
        "nft"
    } else {
        "iptables"
    };
    let counters = match metadata.runtime_pid {
        Some(pid) if metadata.status.is_running() => WorkspaceNetworkPolicy::read_counters(pid)?,
        _ => crate::network::nft::Counters::default(),
    };
    Ok(serde_json::json!({
        "backend": backend,
        "preset": policy.preset,
        "default": policy.default,
        "requires_rules": policy.requires_rules(),
        "requires_proxy": crate::network::nft::requires_proxy(&policy),
        "proxy_running": crate::network::dns_proxy::is_running(),
        "running": metadata.status.is_running(),
        "counters": {
            "allowed_packets": counters.allowed_packets,
            "allowed_bytes": counters.allowed_bytes,
            "denied_packets": counters.denied_packets,
            "denied_bytes": counters.denied_bytes,
        },
    }))
}

pub fn network_log(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    verdict: Option<crate::network::dns_proxy::Verdict>,
    since_seq: u64,
    limit: usize,
) -> Result<serde_json::Value> {
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let entries = crate::network::dns_proxy::log_entries(
        Some(&metadata.name),
        verdict,
        since_seq,
        limit.clamp(1, 500),
    );
    Ok(serde_json::to_value(entries)?)
}

/// Marker selecting the N0 monitor resolver. Presence opts the workspace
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
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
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

pub(crate) fn reapply_workspace_network_policy(workspace: &super::WorkspaceMetadata) -> Result<()> {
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
    let metadata = super::workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let workspace_path = Path::new(&metadata.workspace_path);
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
            let rootfs = PathBuf::from(format!("/proc/{pid}/root"));
            if crate::network::nft::available() && crate::network::nft::requires_proxy(policy) {
                crate::network::dns::provision_proxy_resolv_conf(
                    &rootfs,
                    crate::network::ipam::GATEWAY_IP,
                )?;
            } else if network_monitor_enabled(workspace_path) {
                // The marker slept while the proxy owned DNS; wake it now.
                crate::network::netd::ensure_running(state_dir)?;
                crate::network::dns::provision_netd_resolv_conf(
                    &rootfs,
                    crate::network::ipam::NETD_IP,
                )?;
            } else {
                crate::network::dns::provision_resolv_conf(&rootfs)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/workspace/network_policy.rs"]
mod tests;
