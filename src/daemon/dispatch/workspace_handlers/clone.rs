use super::*;

pub(in crate::daemon::dispatch) fn dispatch_workspace_clone(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let source = require_param_str(params, &["workspace", "workspace_id", "source"])?;
    let snapshot = params.get("from_snapshot").and_then(Value::as_str);
    if let Some(names) = params.get("names").and_then(Value::as_array) {
        let names = names
            .iter()
            .map(|name| {
                name.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("clone names must be strings"))
            })
            .collect::<Result<Vec<_>>>()?;
        let cloned = crate::workspace::clone_count(&config.state_dir, sandbox, source, &names)?;
        return Ok(serde_json::to_value(cloned)?);
    }
    let name = require_param_str(params, &["as", "name", "target"])?;
    let cloned =
        crate::workspace::clone_workspace(&config.state_dir, sandbox, source, name, snapshot)?;
    Ok(serde_json::to_value(cloned)?)
}
