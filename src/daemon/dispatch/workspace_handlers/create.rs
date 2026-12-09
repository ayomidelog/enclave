//! Creating and starting a workspace in one request.

use super::*;

/// Everything a create request parses before any host state changes.
pub(in crate::daemon::dispatch) struct ParsedWorkspaceCreate {
    pub sandbox_id: String,
    pub name: String,
    pub options: workspace::WorkspaceCreateOptions,
    pub start: bool,
}

/// Parse one create request. Shared by the single create and the batch
/// driver's prepare phase, so both validate identically.
pub(in crate::daemon::dispatch) fn parse_workspace_create(
    params: &Value,
) -> Result<ParsedWorkspaceCreate> {
    let sandbox_id = require_param_str(params, &["sandbox_id"])?.to_string();
    let name = require_param_str(params, &["name"])?.to_string();
    let path = params.get("path").and_then(Value::as_str);
    let limits = parse_workspace_limits_create(params)?;
    let auth_providers = params
        .get("auth")
        .map(|_| parse_string_array(params, "auth"))
        .transpose()?
        .unwrap_or_default();
    let owner = params
        .get("owner")
        .and_then(Value::as_str)
        .map(str::to_string);
    let env_tokens = params
        .get("env_tokens")
        .map(|_| parse_string_array(params, "env_tokens"))
        .transpose()?
        .unwrap_or_default();
    let published_ports = parse_published_ports(params, "ports")?.unwrap_or_default();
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
    let network_policy = if let Some(preset) = params.get("network_preset").and_then(Value::as_str)
    {
        crate::network::policy::WorkspaceNetworkPolicy::from_preset(preset)?
    } else {
        match params.get("network") {
            None | Some(Value::Null) => crate::network::policy::WorkspaceNetworkPolicy::default(),
            Some(value) if value.get("mode").is_some() => {
                crate::network::policy::WorkspaceNetworkPolicy::default()
            }
            Some(value) => serde_json::from_value(value.clone())
                .map_err(|error| anyhow::anyhow!("invalid 'network' policy: {error}"))?,
        }
    };
    network_policy.validate()?;
    let clear_tmp_on_restart = params
        .get("clear_tmp_on_restart")
        .map(|_| parse_optional_bool_field(params, "clear_tmp_on_restart"))
        .transpose()?
        .flatten()
        .flatten()
        .unwrap_or(false);
    let keep_running = params
        .get("keep_running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let idle_stop_after_secs = params.get("idle_stop_after_secs").and_then(Value::as_u64);
    let destroy_after_secs = params.get("destroy_after_secs").and_then(Value::as_u64);
    let snapshot_policy = match params.get("snapshot_policy") {
        None | Some(Value::Null) => workspace::WorkspaceSnapshotPolicy::default(),
        Some(value) => serde_json::from_value(value.clone())
            .map_err(|error| anyhow::anyhow!("invalid 'snapshot_policy': {error}"))?,
    };
    let snapshot_policy = workspace::WorkspaceSnapshotPolicy {
        before_destroy: params
            .get("snapshot_before_destroy")
            .and_then(Value::as_bool)
            .unwrap_or(snapshot_policy.before_destroy),
        before_idle_stop: params
            .get("snapshot_before_idle_stop")
            .and_then(Value::as_bool)
            .unwrap_or(snapshot_policy.before_idle_stop),
        before_resize_shrink: params
            .get("snapshot_before_resize_shrink")
            .and_then(Value::as_bool)
            .unwrap_or(snapshot_policy.before_resize_shrink),
        auto_interval_secs: params
            .get("snapshot_auto_interval_secs")
            .and_then(Value::as_u64)
            .or(snapshot_policy.auto_interval_secs),
        retain_latest: params
            .get("snapshot_retain_latest")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .or(snapshot_policy.retain_latest),
    };
    Ok(ParsedWorkspaceCreate {
        sandbox_id,
        name,
        options: workspace::WorkspaceCreateOptions {
            limits,
            home_mount_source: path.map(str::to_string),
            auth_providers,
            owner,
            env_tokens,
            published_ports,
            clear_tmp_on_restart,
            keep_running,
            idle_stop_after_secs,
            destroy_after_secs,
            snapshot_policy,
            network_policy,
            netpolicy,
            cloned_from: None,
            template: None,
        },
        start: params.get("start").and_then(Value::as_bool).unwrap_or(true),
    })
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_create(
    params: &Value,
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
) -> Result<Value> {
    let parsed = parse_workspace_create(params)?;
    let ParsedWorkspaceCreate {
        sandbox_id,
        name,
        options,
        start,
    } = parsed;
    let metadata =
        workspace::create_workspace_with_options(&config.state_dir, &sandbox_id, &name, options)?;
    if !start {
        return Ok(with_transition(
            serde_json::to_value(metadata)?,
            ABSENT,
            WorkspaceStatus::Stopped.as_str(),
        ));
    }
    crate::plugin::lifecycle::pre(
        &config.state_dir,
        "pre_start",
        &crate::plugin::lifecycle::Target::for_workspace(&sandbox_id, &metadata),
        json!({}),
    )?;
    let started = workspace::start_workspace_with_security(
        &config.state_dir,
        &sandbox_id,
        &metadata.id,
        config.workspace_apparmor_profile.as_deref(),
        config.workspace_selinux_label.as_deref(),
    )?;
    let started = ensure_workspace_ports_started(&config.state_dir, &started, port_publisher)?;
    crate::plugin::lifecycle::post(
        &config.state_dir,
        "post_start",
        &crate::plugin::lifecycle::Target::for_workspace(&sandbox_id, &started),
        json!({ "state": "running" }),
    );
    // Creating a workspace also starts it by default, so the response describes
    // the whole change: there was no workspace, and there is now a running one.
    Ok(with_transition(
        serde_json::to_value(started)?,
        ABSENT,
        WorkspaceStatus::Running.as_str(),
    ))
}
