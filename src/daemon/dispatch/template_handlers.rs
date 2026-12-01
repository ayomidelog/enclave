use super::*;

pub(super) fn dispatch_template_build(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id"])?;
    let name = require_param_str(params, &["name"])?;
    let version = require_param_str(params, &["version"])?;
    Ok(serde_json::to_value(workspace::build_template(
        &config.state_dir,
        sandbox,
        workspace,
        name,
        version,
    )?)?)
}

pub(super) fn dispatch_template_build_file(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let text = require_param_str(params, &["template", "text"])?;
    Ok(serde_json::to_value(workspace::build_from_spec(
        &config.state_dir,
        sandbox,
        text,
    )?)?)
}

pub(super) fn dispatch_template_get(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name"])?;
    let version = require_param_str(params, &["version"])?;
    Ok(serde_json::to_value(workspace::get_template(
        &config.state_dir,
        name,
        version,
    )?)?)
}

pub(super) fn dispatch_template_instantiate(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let name = require_param_str(params, &["name"])?;
    let version = require_param_str(params, &["version"])?;
    let workspace = require_param_str(params, &["workspace", "as"])?;
    Ok(serde_json::to_value(workspace::instantiate_template(
        &config.state_dir,
        sandbox,
        name,
        version,
        workspace,
    )?)?)
}

pub(super) fn dispatch_template_remove(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name"])?;
    let version = require_param_str(params, &["version"])?;
    workspace::remove_template(&config.state_dir, name, version)?;
    Ok(serde_json::json!({ "removed": true, "name": name, "version": version }))
}
