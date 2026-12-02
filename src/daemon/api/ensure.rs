use std::thread;
use std::time::{Duration, Instant};

use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Map, Value};

use super::error::Target;
use super::handlers::{body_object, with_identity, Env};
use super::routes::Route;

const ENSURE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn sandbox(
    route: &Route,
    sandbox: &str,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let mut created_body = create_params(body, sandbox, None);
    created_body["name"] = Value::String(sandbox.to_string());
    let start = body.get("start").and_then(Value::as_bool).unwrap_or(true);
    let flattened = flattened_map(body);
    let mut retried = false;
    loop {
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
                    &Value::Object(flattened.clone()),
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
                        with_identity(&Value::Object(flattened.clone()), "sandbox", sandbox, &[]),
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
                return Ok(json!({
                    "sandbox": after,
                    "changed": !changes.is_empty(),
                    "changes": changes,
                }));
            }
            Err(error) if error.code == ErrorCode::SandboxNotFound => {
                match env.call(
                    Target::Sandbox,
                    Some(sandbox),
                    None,
                    "sandbox.create",
                    created_body.clone(),
                ) {
                    Ok(created) => {
                        return Ok(json!({
                            "sandbox": created,
                            "changed": true,
                            "changes": [{
                                "field": "sandbox",
                                "from": null,
                                "to": "running",
                                "applied": "create"
                            }],
                        }));
                    }
                    Err(error) if error.code == ErrorCode::SandboxAlreadyExists && !retried => {
                        retried = true;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn workspace(
    sandbox: &str,
    workspace: &str,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let flattened = flattened_map(body);
    let create_body = create_params_from(flattened.clone(), sandbox, Some(workspace));
    let start = body.get("start").and_then(Value::as_bool).unwrap_or(true);
    let wait = body.get("wait").and_then(Value::as_bool).unwrap_or(false);
    let mut retried = false;
    loop {
        match status(env, sandbox, workspace) {
            Ok(current) => {
                let result =
                    update_existing(sandbox, workspace, body, &flattened, &current, start, env)?;
                if wait {
                    wait_for_workspace(
                        env,
                        sandbox,
                        workspace,
                        if start { "running" } else { "stopped" },
                    )?;
                }
                return Ok(result);
            }
            Err(error) if error.code == ErrorCode::WorkspaceNotFound => {
                let mut create_body = create_body.clone();
                create_body["start"] = Value::Bool(start);
                match env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.create",
                    create_body,
                ) {
                    Ok(created) => {
                        if start {
                            env.call(
                                Target::Workspace,
                                Some(sandbox),
                                Some(workspace),
                                "workspace.start",
                                json!({ "sandbox": sandbox, "workspace": workspace }),
                            )?;
                        }
                        if wait {
                            wait_for_workspace(
                                env,
                                sandbox,
                                workspace,
                                if start { "running" } else { "stopped" },
                            )?;
                        }
                        return Ok(json!({
                            "workspace": created,
                            "changed": true,
                            "changes": [{
                                "field": "workspace",
                                "from": null,
                                "to": if start { "running" } else { "stopped" },
                                "applied": "create"
                            }],
                        }));
                    }
                    Err(error) if error.code == ErrorCode::WorkspaceAlreadyExists && !retried => {
                        retried = true;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn update_existing(
    sandbox: &str,
    workspace: &str,
    body: &Value,
    flattened: &Map<String, Value>,
    current: &Value,
    start: bool,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let mut changes = Vec::new();
    let disk_change = flattened.get("disk_mb").is_some();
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
            with_identity(
                &Value::Object(flattened.clone()),
                "sandbox",
                sandbox,
                &[("workspace", workspace)],
            ),
        )?;
        changes.push(json!({
            "field": "disk_mb",
            "applied": if state == "running" { "restart" } else { "live" }
        }));
    }

    let mut update = update_params(flattened);
    if disk_change {
        update.remove("disk_mb");
        update.remove("memory_mb");
    }
    let update_body = Value::Object(update);
    let update_fields = has_any(
        &update_body,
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
            "snapshot_policy",
            "snapshot_before_destroy",
            "snapshot_before_idle_stop",
            "snapshot_before_resize_shrink",
            "auth",
            "owner",
            "env_tokens",
            "ports",
            "network",
        ],
    );
    if update_fields {
        env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.update",
            with_identity(
                &update_body,
                "sandbox",
                sandbox,
                &[("workspace", workspace)],
            ),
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
    } else if start && state == "paused" {
        env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.resume",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        )?;
        changes.push(json!({
            "field": "state",
            "from": "paused",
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

fn status(env: &Env<'_>, sandbox: &str, workspace: &str) -> Result<Value, ApiError> {
    env.call(
        Target::Workspace,
        Some(sandbox),
        Some(workspace),
        "workspace.status",
        json!({ "sandbox": sandbox, "workspace": workspace }),
    )
}

fn wait_for_workspace(
    env: &Env<'_>,
    sandbox: &str,
    workspace: &str,
    condition: &str,
) -> Result<(), ApiError> {
    let started = Instant::now();
    loop {
        let current = status(env, sandbox, workspace)?;
        let state = current
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if state == condition {
            return Ok(());
        }
        if started.elapsed() >= ENSURE_WAIT_TIMEOUT {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "workspace {workspace} did not reach condition {condition} within {} ms",
                    ENSURE_WAIT_TIMEOUT.as_millis()
                ),
            )
            .with_details(json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "condition": condition,
            })));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn create_params(body: &Value, sandbox: &str, workspace: Option<&str>) -> Value {
    create_params_from(flattened_map(body), sandbox, workspace)
}

fn create_params_from(
    mut params: Map<String, Value>,
    sandbox: &str,
    workspace: Option<&str>,
) -> Value {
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

fn update_params(flattened: &Map<String, Value>) -> Map<String, Value> {
    let mut params = flattened.clone();
    for name in ["wait", "start", "allow_restart", "workspace_dir"] {
        params.remove(name);
    }
    params
}

fn flattened_map(body: &Value) -> Map<String, Value> {
    let mut params = body_object(body);
    for group in ["limits", "lifecycle"] {
        if let Some(Value::Object(values)) = params.remove(group) {
            for (name, value) in values {
                params.entry(name).or_insert(value);
            }
        }
    }
    params
}

fn has_any(body: &Value, names: &[&str]) -> bool {
    names.iter().any(|name| body.get(*name).is_some())
}
