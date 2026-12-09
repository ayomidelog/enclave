use super::*;

pub(in crate::daemon::dispatch) fn dispatch_workspace_clone(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let source = require_param_str(params, &["workspace", "workspace_id", "source"])?;
    let snapshot = params.get("from_snapshot").and_then(Value::as_str);
    let keep_partial = params
        .get("keep_partial")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, source)?;
    let target = crate::plugin::lifecycle::Target::for_workspace(sandbox, &metadata);
    let options = workspace::CloneOptions {
        from_snapshot: snapshot.map(str::to_string),
        quiesce: params
            .get("quiesce")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        limits: match params.get("limits") {
            None | Some(Value::Null) => workspace::WorkspaceLimitsUpdate::default(),
            Some(Value::Object(_)) => {
                super::super::params::parse_workspace_limits_update(&params["limits"])?
            }
            Some(_) => bail!("clone limits must be an object"),
        },
    };
    if let Some(names) = params.get("names").and_then(Value::as_array) {
        let names = names
            .iter()
            .map(|name| {
                name.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("clone names must be strings"))
            })
            .collect::<Result<Vec<_>>>()?;
        let extra = json!({ "targets": names });
        crate::plugin::lifecycle::pre(&config.state_dir, "pre_clone", &target, extra.clone())?;
        let cloned = crate::workspace::clone_count(
            &config.state_dir,
            sandbox,
            source,
            &names,
            keep_partial,
            &options,
        )?;
        crate::plugin::lifecycle::post(&config.state_dir, "post_clone", &target, extra);
        return Ok(serde_json::to_value(cloned)?);
    }
    let name = require_param_str(params, &["as", "name", "target"])?;
    let extra = json!({ "target": name });
    crate::plugin::lifecycle::pre(&config.state_dir, "pre_clone", &target, extra.clone())?;
    let cloned =
        crate::workspace::clone_workspace(&config.state_dir, sandbox, source, name, options)?;
    crate::plugin::lifecycle::post(&config.state_dir, "post_clone", &target, extra);
    Ok(serde_json::to_value(cloned)?)
}
