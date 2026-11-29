use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use super::error::Target;
use super::handlers::{body_object, with_identity, Env};
use super::routes::Route;

pub(super) fn sandbox(
    route: &Route,
    sandbox: &str,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let mut created_body = create_params(body, sandbox, None);
    created_body["name"] = Value::String(sandbox.to_string());
    let start = body.get("start").and_then(Value::as_bool).unwrap_or(true);
    match env.call(
        Target::Sandbox,
        Some(sandbox),
        None,
        "sandbox.status",
        json!({ "sandbox": sandbox }),
    ) {
        Ok(current) => {
            let mut changes = Vec::new();
            let resize = has_any(
                body,
                &[
                    "memory_mb",
                    "disk_mb",
                    "max_procs",
                    "max_running_workspaces",
                    "cpu_percent",
                ],
            );
            if resize {
                env.call(
                    route.target(),
                    Some(sandbox),
                    None,
                    "sandbox.resize",
                    with_identity(body, "sandbox", sandbox, &[]),
                )?;
                changes.push(json!({ "field": "limits", "applied": "live" }));
            }
            let state = current
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if start && state != "running" {
                env.call(
                    route.target(),
                    Some(sandbox),
                    None,
                    "sandbox.start",
                    json!({ "sandbox": sandbox }),
                )?;
                changes.push(json!({
                    "field": "state",
                    "from": state,
                    "to": "running",
                    "applied": "live"
                }));
            }
            let after = env.call(
                Target::Sandbox,
                Some(sandbox),
                None,
                "sandbox.status",
                json!({ "sandbox": sandbox }),
            )?;
            Ok(json!({
                "sandbox": after,
                "changed": !changes.is_empty(),
                "changes": changes,
            }))
        }
        Err(error) if error.code == ErrorCode::SandboxNotFound => {
            let created = env.call(
                Target::Sandbox,
                Some(sandbox),
                None,
                "sandbox.create",
                created_body,
            )?;
            Ok(json!({
                "sandbox": created,
                "changed": true,
                "changes": [{
                    "field": "sandbox",
                    "from": null,
                    "to": "running",
                    "applied": "create"
                }],
            }))
        }
        Err(error) => Err(error),
    }
}

pub(super) fn workspace(
    sandbox: &str,
    workspace: &str,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let create_body = create_params(body, sandbox, Some(workspace));
    let start = body.get("start").and_then(Value::as_bool).unwrap_or(true);
    match status(env, sandbox, workspace) {
        Ok(current) => {
            let mut changes = Vec::new();
            let disk_change = body.get("disk_mb").is_some();
            if disk_change {
                let state = current
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let allow_restart = body
                    .get("allow_restart")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if state == "running" && !allow_restart {
                    return Err(ApiError::new(
                        ErrorCode::RestartRequired,
                        "changing disk allocation requires a workspace restart",
                    )
                    .with_details(json!({
                        "sandbox": sandbox,
                        "workspace": workspace,
                        "field": "disk_mb",
                    }))
                    .with_hint("retry with allow_restart=true"));
                }
                env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.resize",
                    with_identity(body, "sandbox", sandbox, &[("workspace", workspace)]),
                )?;
                changes.push(json!({
                    "field": "disk_mb",
                    "applied": if state == "running" { "restart" } else { "live" }
                }));
            }
            let update_fields = has_any(
                body,
                &[
                    "memory_mb",
                    "max_procs",
                    "max_open_files",
                    "cpu_percent",
                    "cpu_seconds",
                    "keep_running",
                    "idle_stop_after_secs",
                    "destroy_after_secs",
                    "clear_tmp_on_restart",
                    "auth",
                    "owner",
                    "env_tokens",
                    "ports",
                ],
            ) || body.get("limits").is_some()
                || body.get("lifecycle").is_some();
            if update_fields && !disk_change {
                env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.update",
                    with_identity(body, "sandbox", sandbox, &[("workspace", workspace)]),
                )?;
                changes.push(json!({ "field": "definition", "applied": "live" }));
            }
            let state = current
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if start && state == "stopped" {
                env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.start",
                    json!({ "sandbox": sandbox, "workspace": workspace }),
                )?;
                changes.push(json!({
                    "field": "state",
                    "from": "stopped",
                    "to": "running",
                    "applied": "live"
                }));
            }
            let after = status(env, sandbox, workspace)?;
            Ok(json!({
                "workspace": after,
                "changed": !changes.is_empty(),
                "changes": changes,
            }))
        }
        Err(error) if error.code == ErrorCode::WorkspaceNotFound => {
            let mut create_body = create_body;
            create_body["start"] = Value::Bool(start);
            let created = env.call(
                Target::Workspace,
                Some(sandbox),
                Some(workspace),
                "workspace.create",
                create_body,
            )?;
            if start {
                env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.start",
                    json!({ "sandbox": sandbox, "workspace": workspace }),
                )?;
            }
            Ok(json!({
                "workspace": created,
                "changed": true,
                "changes": [{
                    "field": "workspace",
                    "from": null,
                    "to": if start { "running" } else { "stopped" },
                    "applied": "create"
                }],
            }))
        }
        Err(error) => Err(error),
    }
}

fn status(env: &Env<'_>, sandbox: &str, workspace: &str) -> Result<Value, ApiError> {
    env.call(
        Target::Workspace,
        Some(sandbox),
        Some(workspace),
        "workspace.status",
        json!({ "sandbox": sandbox, "workspace": workspace }),
    )
}

fn create_params(body: &Value, sandbox: &str, workspace: Option<&str>) -> Value {
    let mut params = body_object(body);
    for group in ["limits", "lifecycle"] {
        if let Some(Value::Object(values)) = params.remove(group) {
            for (name, value) in values {
                params.entry(name).or_insert(value);
            }
        }
    }
    for name in ["wait", "start", "allow_restart"] {
        params.remove(name);
    }
    if let Some(path) = params.remove("workspace_dir") {
        params.entry("path").or_insert(path);
    }
    params.insert("sandbox_id".to_string(), Value::String(sandbox.to_string()));
    if let Some(workspace) = workspace {
        params.insert("name".to_string(), Value::String(workspace.to_string()));
    }
    Value::Object(params)
}

fn has_any(body: &Value, names: &[&str]) -> bool {
    names.iter().any(|name| body.get(*name).is_some())
}
