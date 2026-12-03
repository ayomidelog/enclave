use std::collections::BTreeMap;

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
        write_scope(params)?,
    )?)?)
}

pub(super) fn dispatch_template_build_file(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let text = require_param_str(params, &["template", "text"])?;
    Ok(serde_json::to_value(workspace::build_from_spec(
        &config.state_dir,
        sandbox,
        text,
        &param_values(params)?,
        write_scope(params)?,
    )?)?)
}

fn param_values(params: &Value) -> Result<BTreeMap<String, Value>> {
    match params.get("params") {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(map)) => Ok(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
        Some(_) => bail!("template params must be an object"),
    }
}

fn write_scope(params: &Value) -> Result<workspace::TemplateScope> {
    match params.get("scope") {
        None | Some(Value::Null) => Ok(workspace::TemplateScope::Project),
        Some(Value::String(raw)) => workspace::TemplateScope::parse(raw),
        Some(_) => bail!("template scope must be project, user, or system"),
    }
}

fn read_scope(params: &Value) -> Result<Option<workspace::TemplateScope>> {
    match params.get("scope") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => Ok(Some(workspace::TemplateScope::parse(raw)?)),
        Some(_) => bail!("template scope must be project, user, or system"),
    }
}

pub(super) fn dispatch_template_list(params: &Value, config: &DaemonConfig) -> Result<Value> {
    Ok(serde_json::to_value(workspace::list_templates(
        &config.state_dir,
        read_scope(params)?,
    )?)?)
}

pub(super) fn dispatch_template_get(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name"])?;
    let version = require_param_str(params, &["version"])?;
    Ok(serde_json::to_value(workspace::get_template(
        &config.state_dir,
        name,
        version,
        read_scope(params)?,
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
        read_scope(params)?,
    )?)?)
}

pub(super) fn dispatch_template_remove(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name"])?;
    let version = require_param_str(params, &["version"])?;
    workspace::remove_template(&config.state_dir, name, version, write_scope(params)?)?;
    Ok(serde_json::json!({ "removed": true, "name": name, "version": version }))
}
