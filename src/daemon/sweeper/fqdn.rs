use super::*;

pub(crate) fn refresh_fqdn_policies(config: &DaemonConfig, services: &DaemonServices) {
    let workspaces = match activity_service::running_workspaces(&config.state_dir, None) {
        Ok(workspaces) => workspaces,
        Err(error) => {
            tracing::warn!("failed to list running workspaces for FQDN refresh: {error:#}");
            return;
        }
    };
    for workspace in workspaces {
        let policy = match crate::network::policy::WorkspaceNetworkPolicy::read(
            std::path::Path::new(&workspace.workspace_path),
        ) {
            Ok(policy) => policy,
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace.id,
                    "failed to read network policy for FQDN refresh: {error:#}"
                );
                continue;
            }
        };
        if !policy.has_fqdn() {
            continue;
        }
        // The DNS proxy owns the timeout sets on the nft backend, and a table
        // replace would flush them. Re-resolution only serves the static paths.
        if crate::network::nft::available() && crate::network::nft::requires_proxy(&policy) {
            continue;
        }
        let resolved = match policy.resolved() {
            Ok(resolved) => resolved,
            Err(error) => {
                tracing::warn!(
                    workspace = %workspace.id,
                    "failed to resolve FQDN network policy; keeping the previous rules: {error:#}"
                );
                continue;
            }
        };
        let fingerprint = match serde_json::to_string(&resolved) {
            Ok(fingerprint) => fingerprint,
            Err(error) => {
                tracing::warn!(workspace = %workspace.id, "failed to fingerprint FQDN policy: {error:#}");
                continue;
            }
        };
        if !services
            .fqdn_cache
            .needs_refresh(&workspace.id, &fingerprint)
        {
            continue;
        }
        let Some(pid) = workspace.runtime_pid else {
            continue;
        };
        match policy.apply_resolved_replacing(pid, &resolved) {
            Ok(()) => services.fqdn_cache.record(&workspace.id, &fingerprint),
            Err(error) => tracing::warn!(
                workspace = %workspace.id,
                "failed to refresh FQDN network policy; keeping the previous rules: {error:#}"
            ),
        }
    }
}
