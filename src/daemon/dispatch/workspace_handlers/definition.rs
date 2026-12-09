//! Reading and changing a workspace definition: list, update, resize.

use super::*;

pub(in crate::daemon::dispatch) fn dispatch_workspace_list(
    params: &Value,
    config: &DaemonConfig,
    lease_manager: &crate::daemon::lease_manager::LeaseManager,
) -> Result<Value> {
    let project = crate::project::current();
    let leases = lease_manager.list_for(&project);
    let mark_leased = |items: &mut [workspace::WorkspaceListItem], sandbox_id: Option<&str>| {
        for item in items.iter_mut() {
            let matching = leases.iter().find(|lease| {
                lease.target.workspace.as_deref() == Some(item.id.as_str())
                    || (sandbox_id.is_some() && lease.target.sandbox.as_deref() == sandbox_id)
            });
            if let Some(lease) = matching {
                item.leased = true;
                item.lease_id = Some(lease.lease_id.clone());
            }
        }
    };
    let sandbox_id = params.get("sandbox_id").and_then(Value::as_str);
    if let Some(selector) = sandbox_id {
        let mut items = workspace::list_workspace_items(&config.state_dir, selector)?;
        // Lease targets carry canonical ids; resolve the selector once so
        // sandbox-wide leases match too.
        let resolved = crate::registry::with_registry(&config.state_dir, |registry| {
            crate::sandbox::resolve_sandbox_id(registry, selector)
        })
        .ok();
        mark_leased(&mut items, resolved.as_deref().or(Some(selector)));
        return Ok(serde_json::to_value(items)?);
    }
    let workspaces = workspace::list_workspaces(&config.state_dir, None)?;
    Ok(serde_json::to_value(workspaces)?)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_update(
    params: &Value,
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let auth_providers = params
        .get("auth")
        .map(|_| parse_string_array(params, "auth"))
        .transpose()?;
    // A present-but-null owner clears the binding; an absent one leaves it.
    let owner = match params.get("owner") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(value)) => Some(Some(value.clone())),
        Some(_) => bail!("owner must be a string or null"),
    };
    let env_tokens = params
        .get("env_tokens")
        .map(|_| parse_string_array(params, "env_tokens"))
        .transpose()?;
    let published_ports = parse_published_ports(params, "ports")?;
    let limits = parse_workspace_limits_update(params)?;
    // A `mode` key marks a new-model bundle; its absence is the legacy
    // policy shape, exactly as before.
    let netpolicy = match params.get("network") {
        Some(value) if value.get("mode").is_some() => {
            let bundle: enclave_netpolicy::compiler::RawPolicyBundle =
                serde_json::from_value(value.clone())
                    .map_err(|error| anyhow::anyhow!("invalid 'network' policy: {error}"))?;
            let preset = params
                .get("netpolicy_preset")
                .filter(|value| !value.is_null())
                .map(|value| {
                    serde_json::from_value::<crate::network::policy_doc::PresetRef>(value.clone())
                        .map_err(|error| anyhow::anyhow!("invalid 'netpolicy_preset': {error}"))
                })
                .transpose()?;
            Some((bundle, preset))
        }
        _ => None,
    };
    let network_policy = match params.get("network") {
        None | Some(Value::Null) => None,
        Some(value) if value.get("mode").is_some() => None,
        Some(value) => Some(
            serde_json::from_value::<crate::network::policy::WorkspaceNetworkPolicy>(value.clone())
                .map_err(|error| anyhow::anyhow!("invalid 'network' policy: {error}"))?,
        ),
    };
    if let Some(policy) = &network_policy {
        policy.validate()?;
    }
    let snapshot_policy = match params.get("snapshot_policy") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            serde_json::from_value(value.clone())
                .map_err(|error| anyhow::anyhow!("invalid 'snapshot_policy': {error}"))?,
        ),
    };
    let snapshot_policy = snapshot_policy.or_else(|| {
        if params.get("snapshot_before_destroy").is_some()
            || params.get("snapshot_before_idle_stop").is_some()
            || params.get("snapshot_before_resize_shrink").is_some()
            || params.get("snapshot_auto_interval_secs").is_some()
            || params.get("snapshot_retain_latest").is_some()
        {
            Some(workspace::WorkspaceSnapshotPolicy {
                before_destroy: params
                    .get("snapshot_before_destroy")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                before_idle_stop: params
                    .get("snapshot_before_idle_stop")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                before_resize_shrink: params
                    .get("snapshot_before_resize_shrink")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                auto_interval_secs: params
                    .get("snapshot_auto_interval_secs")
                    .and_then(Value::as_u64),
                retain_latest: params
                    .get("snapshot_retain_latest")
                    .and_then(Value::as_u64)
                    .and_then(|value| usize::try_from(value).ok()),
            })
        } else {
            None
        }
    });
    // The daemon defaults apply only when the workspace has no declared limit.
    // An explicit resize or update remains authoritative.
    update_workspace_definition_with_runtime(
        &config.state_dir,
        WorkspaceDefinitionUpdateRequest {
            sandbox,
            workspace_selector,
            auth_providers,
            owner,
            env_tokens,
            published_ports,
            limits_update: limits,
            snapshot_policy,
        },
        port_publisher,
    )?;
    if let Some(policy) = network_policy {
        workspace::set_workspace_network_policy_committed(
            &config.state_dir,
            sandbox,
            workspace_selector,
            &policy,
        )?;
    }
    if let Some((bundle, preset)) = netpolicy {
        workspace::set_netpolicy_doc(
            &config.state_dir,
            sandbox,
            workspace_selector,
            bundle,
            preset,
        )?;
    }
    Ok(json!({"updated": true}))
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_resize(
    params: &Value,
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let new_disk_bytes = parse_optional_disk_bytes(params)?;
    let new_memory_bytes = parse_optional_memory_bytes(params)?;
    if new_disk_bytes.is_none() && new_memory_bytes.is_none() {
        bail!("workspace.resize requires 'disk_mb' or 'memory_mb'");
    }
    let current = workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
    // A disk resize stops and restarts a running workspace, which drops its published
    // ports until the relaunch puts them back. They are withdrawn before the stop so
    // the host never has a listener forwarding to a runtime that is gone. A memory
    // resize does not interrupt anything, so it leaves the ports alone.
    let disk_changes = new_disk_bytes.is_some_and(|bytes| current.limits.disk_bytes != Some(bytes));
    if current.status.is_running() && disk_changes {
        port_publisher.clear_workspace_ports(&current.sandbox_id, &current.id);
    }

    let result = workspace::resize_workspace_with_security(
        &config.state_dir,
        sandbox,
        workspace_selector,
        new_disk_bytes,
        new_memory_bytes,
        config.workspace_apparmor_profile.as_deref(),
        config.workspace_selinux_label.as_deref(),
    )?;
    if result.restarted {
        let metadata =
            workspace::workspace_metadata(&config.state_dir, sandbox, &result.workspace_id)?;
        ensure_workspace_ports_started(&config.state_dir, &metadata, port_publisher)?;
    }
    Ok(serde_json::to_value(result)?)
}
