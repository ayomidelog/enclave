use super::*;

pub(super) fn install(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let source = require_param_str(params, &["source", "path"])?;
    Ok(serde_json::to_value(crate::plugin::install(
        &config.state_dir,
        std::path::Path::new(source),
    )?)?)
}

pub(super) fn set_enabled(params: &Value, config: &DaemonConfig, enabled: bool) -> Result<Value> {
    let name = require_param_str(params, &["name", "plugin"])?;
    Ok(serde_json::to_value(crate::plugin::set_enabled(
        &config.state_dir,
        name,
        enabled,
    )?)?)
}

pub(super) fn logs(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name", "plugin"])?;
    let limit = params.get("tail").and_then(Value::as_u64).unwrap_or(200) as usize;
    let lines = crate::plugin::tail_logs(&config.state_dir, name, limit)?;
    Ok(json!({ "name": name, "lines": lines }))
}

pub(super) fn permissions(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name", "plugin"])?;
    Ok(serde_json::to_value(crate::plugin::permissions(
        &config.state_dir,
        name,
    )?)?)
}

pub(super) fn remove_key(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name", "key"])?;
    Ok(json!({
        "name": name,
        "removed": crate::plugin::remove_key(&config.state_dir, name)?,
    }))
}
