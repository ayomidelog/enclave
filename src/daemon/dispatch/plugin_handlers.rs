use super::*;

pub(super) fn install(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let source = require_param_str(params, &["source", "path"])?;
    Ok(serde_json::to_value(crate::plugin::install_source(
        &config.state_dir,
        source,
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

pub(super) fn config_dispatch(params: &Value, config: &DaemonConfig) -> Result<Value> {
    let name = require_param_str(params, &["name", "plugin"])?;
    if params.get("config").is_some() && params.get("config") != Some(&serde_json::Value::Null) {
        // set path
        let plugin = crate::plugin::permissions(&config.state_dir, name)?;
        let value = params
            .get("config")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        crate::plugin::config::validate(&plugin, &config.state_dir, &value)?;
        crate::plugin::config::save(&config.state_dir, name, &value)?;
        return Ok(serde_json::json!({ "name": name, "config": value }));
    }
    let value = crate::plugin::config::load(&config.state_dir, name)?;
    Ok(serde_json::json!({ "name": name, "config": value.unwrap_or(serde_json::Value::Null) }))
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
