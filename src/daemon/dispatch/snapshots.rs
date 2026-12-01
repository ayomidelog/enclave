use super::*;

pub(super) fn dispatch_workspace_snapshot(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let name = params.get("name").and_then(Value::as_str);
    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
    let target = crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata);
    let extra = json!({ "snapshot": name });
    crate::plugin::lifecycle::pre(&config.state_dir, "pre_snapshot", &target, extra.clone())?;
    let result =
        workspace::create_workspace_snapshot(&config.state_dir, sandbox, workspace_selector, name)?;
    crate::plugin::lifecycle::post(&config.state_dir, "post_snapshot", &target, extra);
    Ok(serde_json::to_value(result)?)
}

pub(super) fn dispatch_workspace_restore(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let snapshot = require_param_str(params, &["snapshot"])?;
    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
    let target = crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata);
    let extra = json!({ "snapshot": snapshot });
    crate::plugin::lifecycle::pre(&config.state_dir, "pre_restore", &target, extra.clone())?;
    let result = workspace::restore_workspace_snapshot(
        &config.state_dir,
        sandbox,
        workspace_selector,
        snapshot,
    )?;
    crate::plugin::lifecycle::post(&config.state_dir, "post_restore", &target, extra);
    Ok(serde_json::to_value(result)?)
}

pub(super) fn dispatch_workspace_snapshot_gc(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let keep = params
        .get("keep")
        .and_then(Value::as_u64)
        .unwrap_or(workspace::DEFAULT_SNAPSHOT_KEEP as u64) as usize;
    let removed =
        workspace::gc_workspace_snapshots(&config.state_dir, sandbox, workspace_selector, keep)?;
    Ok(serde_json::to_value(removed)?)
}

pub(super) fn dispatch_workspace_snapshot_delete(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let snapshot = require_param_str(params, &["snapshot"])?;
    workspace::delete_workspace_snapshot(&config.state_dir, sandbox, workspace_selector, snapshot)?;
    Ok(json!({ "deleted": snapshot }))
}

pub(super) fn dispatch_workspace_snapshot_export(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let snapshot = require_param_str(params, &["snapshot"])?;
    let output = require_param_str(params, &["output"])?;
    let result = workspace::export_workspace_snapshot_archive(
        &config.state_dir,
        sandbox,
        workspace_selector,
        snapshot,
        std::path::Path::new(output),
    )?;
    Ok(serde_json::to_value(result)?)
}

pub(super) fn dispatch_workspace_snapshot_import(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let archive = require_param_str(params, &["archive"])?;
    let name = params.get("name").and_then(Value::as_str);
    let replace = params
        .get("replace")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let result = workspace::import_workspace_snapshot_archive(
        &config.state_dir,
        sandbox,
        workspace_selector,
        std::path::Path::new(archive),
        name,
        replace,
    )?;
    Ok(serde_json::to_value(result)?)
}

pub(super) fn dispatch_workspace_snapshot_verify(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let snapshot = require_param_str(params, &["snapshot", "name"])?;
    Ok(serde_json::to_value(workspace::verify_workspace_snapshot(
        &config.state_dir,
        sandbox,
        workspace,
        snapshot,
    )?)?)
}

pub(super) fn dispatch_workspace_snapshot_diff(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let left = require_param_str(params, &["from", "a", "snapshot_a"])?;
    let right = require_param_str(params, &["to", "b", "snapshot_b"])?;
    Ok(serde_json::to_value(workspace::diff_workspace_snapshots(
        &config.state_dir,
        sandbox,
        workspace,
        left,
        right,
    )?)?)
}
