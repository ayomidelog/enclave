//! Bringing the Enclavefile workspaces up as one batch.

use super::*;

/// Split a workspace section's network and ports for creation params:
/// the `network` value (legacy policy or bundle JSON, null when absent),
/// preset provenance when the file named one, and `ports` merged with
/// the ingress section's `publish` entries (deduped, file order kept).
fn network_params(
    workspace: &crate::enclavefile::WorkspaceSection,
) -> Result<(serde_json::Value, serde_json::Value, Vec<String>)> {
    let mut ports = workspace.ports.clone();
    let mut network = serde_json::Value::Null;
    let mut preset = serde_json::Value::Null;
    if let Some(section) = &workspace.network {
        let wire = section.wire()?;
        network = wire.network;
        if let Some(provenance) = wire.preset {
            preset = provenance;
        }
        for spec in wire.publish {
            if !ports.contains(&spec) {
                ports.push(spec);
            }
        }
    }
    Ok((network, preset, ports))
}

pub(super) fn bring_up_workspaces(
    socket: &Path,
    ef: &Enclavefile,
    ef_path: &Path,
    selected: &[String],
    start: bool,
) -> Result<()> {
    let definitions = ef
        .workspace
        .iter()
        .enumerate()
        .map(|(index, (key, workspace))| {
            let workspace_dir = match (
                workspace.workspace_dir.as_deref(),
                workspace.path.as_deref(),
            ) {
                (Some(raw), _) => Some(
                    crate::enclavefile::resolve_workspace_host_dir(ef_path, raw, "workspace_dir")
                        .with_context(|| format!("failed to resolve workspace '{}'", key))?,
                ),
                (None, Some(raw)) => Some(
                    crate::enclavefile::resolve_workspace_host_dir(ef_path, raw, "path")
                        .with_context(|| format!("failed to resolve workspace '{}'", key))?,
                ),
                (None, None) => None,
            };
            Ok::<_, anyhow::Error>((index, key.as_str(), workspace, workspace_dir))
        })
        .collect::<Result<Vec<_>>>()?;
    let definitions = definitions
        .into_iter()
        .filter(|(_, _, workspace, _)| selected.contains(&workspace.name))
        .collect::<Vec<_>>();

    if start {
        start_workspace_definitions_bulk(socket, &ef.sandbox.name, &definitions)?;
    } else {
        create_workspace_definitions_bulk(socket, &ef.sandbox.name, &definitions)?;
    }

    Ok(())
}

fn create_workspace_definitions_bulk(
    socket: &Path,
    sandbox_name: &str,
    definitions: &[(
        usize,
        &str,
        &crate::enclavefile::WorkspaceSection,
        Option<String>,
    )],
) -> Result<()> {
    let existing = send(
        socket,
        "workspace.list",
        json!({ "sandbox_id": sandbox_name }),
    )
    .ok()
    .and_then(|value| value.as_array().cloned())
    .unwrap_or_default();
    for (_, _, workspace, workspace_dir) in definitions {
        if existing.iter().any(|item| item["name"] == workspace.name) {
            continue;
        }
        let (network, preset, ports) = network_params(workspace)?;
        let request = json!({
            "sandbox_id": sandbox_name,
            "name": workspace.name,
            "path": workspace_dir,
            "cpu_seconds": workspace.cpu_seconds,
            "cpu_percent": workspace.cpu_percent,
            "memory_mb": workspace.memory_mb,
            "max_procs": workspace.max_procs,
            "max_open_files": workspace.max_open_files,
            "disk_mb": workspace.disk_mb,
            "clear_tmp_on_restart": workspace.clear_tmp_on_restart,
            "keep_running": workspace.keep_running,
            "idle_stop_after_secs": workspace.idle_stop_after_secs,
            "destroy_after_secs": workspace.destroy_after_secs,
            "snapshot_policy": {
                "before_destroy": workspace.snapshot_before_destroy,
                "before_idle_stop": workspace.snapshot_before_idle_stop,
                "before_resize_shrink": workspace.snapshot_before_resize_shrink,
                "auto_interval_secs": workspace.snapshot_auto_interval_secs,
                "retain_latest": workspace.snapshot_retain_latest,
            },
            "auth": workspace.auth,
            "owner": workspace.owner,
            "env_tokens": workspace.env_tokens,
            "ports": ports,
            "network": network,
            "netpolicy_preset": preset,
        });
        send_managed(socket, "workspace.create", request)?;
    }
    Ok(())
}

pub(super) fn start_workspace_definitions_bulk(
    socket: &Path,
    sandbox_name: &str,
    definitions: &[(
        usize,
        &str,
        &crate::enclavefile::WorkspaceSection,
        Option<String>,
    )],
) -> Result<()> {
    if definitions.is_empty() {
        return Ok(());
    }
    let workspaces = definitions
        .iter()
        .map(|(_, _, workspace, workspace_dir)| {
            let (network, preset, ports) = network_params(workspace)?;
            Ok::<_, anyhow::Error>(json!({
                "sandbox_id": sandbox_name,
                "name": workspace.name,
                "path": workspace_dir,
                "cpu_seconds": workspace.cpu_seconds,
                "cpu_percent": workspace.cpu_percent,
                "memory_mb": workspace.memory_mb,
                "max_procs": workspace.max_procs,
                "max_open_files": workspace.max_open_files,
                "disk_mb": workspace.disk_mb,
                "clear_tmp_on_restart": workspace.clear_tmp_on_restart,
                "keep_running": workspace.keep_running,
                "idle_stop_after_secs": workspace.idle_stop_after_secs,
                "destroy_after_secs": workspace.destroy_after_secs,
                "snapshot_policy": {
                    "before_destroy": workspace.snapshot_before_destroy,
                    "before_idle_stop": workspace.snapshot_before_idle_stop,
                    "before_resize_shrink": workspace.snapshot_before_resize_shrink,
                    "auto_interval_secs": workspace.snapshot_auto_interval_secs,
                    "retain_latest": workspace.snapshot_retain_latest,
                },
                "run_ttl_secs": workspace.run_ttl_secs,
                "run_keep_running": workspace.run_keep_running,
                "auth": workspace.auth,
                "owner": workspace.owner,
                "env_tokens": workspace.env_tokens,
                "ports": ports,
                "network": network,
                "netpolicy_preset": preset,
                "run": workspace.run,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let result = send_managed(
        socket,
        "workspace.start_many",
        json!({ "workspaces": workspaces }),
    )?;
    let failures = result
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| {
            item.get("ok")
                .and_then(|value| value.as_bool())
                .is_some_and(|ok| !ok)
        })
        .map(|item| {
            item.get("error")
                .and_then(|error| error.as_str())
                .unwrap_or("workspace startup failed")
                .to_string()
        })
        .collect::<Vec<_>>();
    if !failures.is_empty() {
        bail!(
            "one or more workspaces failed to start: {}",
            failures.join("; ")
        );
    }
    Ok(())
}
