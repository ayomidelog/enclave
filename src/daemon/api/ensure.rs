use std::thread;
use std::time::{Duration, Instant};

use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Map, Value};

use super::error::Target;
use super::handlers::{body_object, with_identity, Env};
use super::routes::Route;

const ENSURE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const MIB: u64 = 1024 * 1024;

fn change(field: &str, from: Option<Value>, to: Option<Value>, applied: &str) -> Value {
    serde_json::to_value(enclave_protocol::Change {
        field: field.to_string(),
        from,
        to,
        applied: applied.to_string(),
    })
    .expect("change serializes")
}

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
                let pending = scalar_diffs(
                    &flattened,
                    &current,
                    &[
                        ("memory_mb", "memory_bytes", Unit::Megabytes),
                        ("disk_mb", "disk_bytes", Unit::Megabytes),
                        ("max_procs", "max_processes", Unit::Raw),
                        (
                            "max_running_workspaces",
                            "max_running_workspaces",
                            Unit::Raw,
                        ),
                        ("cpu_percent", "cpu_percent", Unit::Raw),
                    ],
                );
                if !pending.is_empty() {
                    let mut resize = Map::new();
                    for (field, _, to) in &pending {
                        resize.insert((*field).to_string(), to.clone());
                    }
                    env.call(
                        route.target(),
                        Some(sandbox),
                        None,
                        "sandbox.resize",
                        with_identity(&Value::Object(resize), "sandbox", sandbox, &[]),
                    )?;
                    for (field, from, to) in pending {
                        changes.push(change(field, Some(from), Some(to), "live"));
                    }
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
                    changes.push(change(
                        "state",
                        Some(json!(state)),
                        Some(json!("running")),
                        "live",
                    ));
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
            // A name owned by another project is absent from this one:
            // ensure converges the caller's project, never the neighbor's.
            Err(error)
                if error.code == ErrorCode::SandboxNotFound
                    || error.code == ErrorCode::ProjectForbidden =>
            {
                match env.call(
                    Target::Sandbox,
                    Some(sandbox),
                    None,
                    "sandbox.create",
                    created_body.clone(),
                ) {
                    Ok(_) => {
                        let after = env.call(
                            Target::Sandbox,
                            Some(sandbox),
                            None,
                            "sandbox.status",
                            json!({ "sandbox": sandbox }),
                        )?;
                        return Ok(json!({
                            "sandbox": after,
                            "changed": true,
                            "changes": [change("sandbox", None, Some(json!("running")), "create")],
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
    let wait = wait_spec(body.get("wait"), start);
    let mut retried = false;
    loop {
        match status(env, sandbox, workspace) {
            Ok(current) => {
                let result =
                    update_existing(sandbox, workspace, body, &flattened, &current, start, env)?;
                if let Some((condition, timeout)) = &wait {
                    wait_for_workspace(env, sandbox, workspace, condition, *timeout)?;
                }
                return Ok(result);
            }
            // A name owned by another project is absent from this one:
            // ensure converges the caller's project, never the neighbor's.
            Err(error)
                if error.code == ErrorCode::WorkspaceNotFound
                    || error.code == ErrorCode::ProjectForbidden =>
            {
                let mut create_body = create_body.clone();
                create_body["start"] = Value::Bool(start);
                match env.call(
                    Target::Workspace,
                    Some(sandbox),
                    Some(workspace),
                    "workspace.create",
                    create_body,
                ) {
                    Ok(_) => {
                        if start {
                            env.call(
                                Target::Workspace,
                                Some(sandbox),
                                Some(workspace),
                                "workspace.start",
                                json!({ "sandbox": sandbox, "workspace": workspace }),
                            )?;
                        }
                        if let Some((condition, timeout)) = &wait {
                            wait_for_workspace(env, sandbox, workspace, condition, *timeout)?;
                        }
                        let after = status(env, sandbox, workspace)?;
                        return Ok(json!({
                            "workspace": after,
                            "changed": true,
                            "changes": [change(
                                "workspace",
                                None,
                                Some(json!(if start { "running" } else { "stopped" })),
                                "create",
                            )],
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
    let mut disk_resized = false;
    match flattened.get("disk_mb") {
        Some(value) if value.is_null() => {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                "disk_mb cannot be cleared: a disk allocation is storage, not a limit; \
                 destroy and recreate the workspace to drop it",
            )
            .with_details(json!({
                "sandbox": sandbox,
                "workspace": workspace,
                "field": "disk_mb",
            })));
        }
        Some(value) => {
            let want_mb = value.as_u64().ok_or_else(|| {
                ApiError::new(ErrorCode::InvalidArgument, "disk_mb must be an integer")
            })?;
            let from = megabytes(current.pointer("/limits/disk_bytes"));
            if from.as_u64() != Some(want_mb) {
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
                let resized = env.call(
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
                disk_resized = true;
                let applied = if state == "running" {
                    "restart"
                } else {
                    "live"
                };
                changes.push(change(
                    "disk_mb",
                    Some(from),
                    Some(megabytes(resized.get("new_disk_bytes"))),
                    applied,
                ));
                if flattened.get("memory_mb").is_some() {
                    let memory_from = megabytes(resized.get("previous_memory_bytes"));
                    let memory_to = megabytes(resized.get("new_memory_bytes"));
                    if memory_from != memory_to {
                        changes.push(change(
                            "memory_mb",
                            Some(memory_from),
                            Some(memory_to),
                            "live",
                        ));
                    }
                }
            }
        }
        None => {}
    }

    let mut update = update_params(flattened);
    update.remove("disk_mb");
    if disk_resized {
        update.remove("memory_mb");
    }
    let scalars = [
        ("memory_mb", "memory_bytes", Unit::Megabytes),
        ("max_procs", "max_processes", Unit::Raw),
        ("max_open_files", "max_open_files", Unit::Raw),
        ("cpu_percent", "cpu_percent", Unit::Raw),
        ("cpu_seconds", "cpu_seconds", Unit::Raw),
        ("keep_running", "keep_running", Unit::Bool),
        ("idle_stop_after_secs", "idle_stop_after_secs", Unit::Raw),
        ("destroy_after_secs", "destroy_after_secs", Unit::Raw),
        ("clear_tmp_on_restart", "clear_tmp_on_restart", Unit::Bool),
    ];
    let pending = scalar_diffs(&update, current, &scalars);
    for (field, _, _) in &scalars {
        if !pending.iter().any(|(name, _, _)| name == field) {
            update.remove(*field);
        }
    }
    let complex: Vec<&str> = [
        "auth",
        "owner",
        "env_tokens",
        "ports",
        "network",
        "snapshot_policy",
        "snapshot_before_destroy",
        "snapshot_before_idle_stop",
        "snapshot_before_resize_shrink",
    ]
    .into_iter()
    .filter(|field| update.get(*field).is_some())
    .collect();
    if pending.is_empty() && complex.is_empty() {
        // Nothing differs; skip the update call so a no-op ensure reports
        // changed=false instead of churning the registry and the runtime.
    } else {
        env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.update",
            with_identity(
                &Value::Object(update),
                "sandbox",
                sandbox,
                &[("workspace", workspace)],
            ),
        )?;
        for (field, from, to) in pending {
            changes.push(change(field, Some(from), Some(to), "live"));
        }
        for field in complex {
            changes.push(change(field, None, None, "live"));
        }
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
        changes.push(change(
            "state",
            Some(json!("stopped")),
            Some(json!("running")),
            "live",
        ));
    } else if start && state == "paused" {
        env.call(
            Target::Workspace,
            Some(sandbox),
            Some(workspace),
            "workspace.resume",
            json!({ "sandbox": sandbox, "workspace": workspace }),
        )?;
        changes.push(change(
            "state",
            Some(json!("paused")),
            Some(json!("running")),
            "live",
        ));
    }
    let after = status(env, sandbox, workspace)?;
    Ok(json!({
        "workspace": after,
        "changed": !changes.is_empty(),
        "changes": changes,
    }))
}

#[derive(Clone, Copy)]
enum Unit {
    Raw,
    Megabytes,
    Bool,
}

fn scalar_diffs<'a>(
    requested: &Map<String, Value>,
    current: &Value,
    fields: &'a [(&'a str, &'a str, Unit)],
) -> Vec<(&'a str, Value, Value)> {
    let mut pending = Vec::new();
    for (field, status_key, unit) in fields {
        let Some(want) = requested.get(*field) else {
            continue;
        };
        let from = match unit {
            Unit::Raw => current
                .pointer(&format!("/limits/{status_key}"))
                .or_else(|| current.get(*status_key))
                .cloned()
                .unwrap_or(Value::Null),
            Unit::Megabytes => megabytes(
                current
                    .pointer(&format!("/limits/{status_key}"))
                    .or_else(|| current.get(*status_key)),
            ),
            Unit::Bool => current.get(*status_key).cloned().unwrap_or(Value::Null),
        };
        let to = match (unit, want.is_null()) {
            (Unit::Bool, true) => Value::Bool(false),
            _ => want.clone(),
        };
        if from != to {
            pending.push((*field, from, to));
        }
    }
    pending
}

fn megabytes(value: Option<&Value>) -> Value {
    match value.and_then(Value::as_u64) {
        Some(bytes) => Value::from(bytes / MIB),
        None => Value::Null,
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

/// The ensure `wait` argument: `true` waits for the start/stop
/// default, while the SDKs send `{condition, timeout_ms}` to name
/// their own. Anything else (including `false` and absent) waits
/// for nothing.
fn wait_spec(wait: Option<&Value>, start: bool) -> Option<(String, Duration)> {
    let default_condition = if start { "running" } else { "stopped" };
    match wait {
        Some(Value::Bool(true)) => Some((default_condition.to_string(), ENSURE_WAIT_TIMEOUT)),
        Some(Value::Object(object)) => {
            let condition = object
                .get("condition")
                .and_then(Value::as_str)
                .unwrap_or(default_condition)
                .to_string();
            let timeout_ms = object
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(30_000);
            Some((
                condition,
                Duration::from_millis(timeout_ms.clamp(1, 300_000)),
            ))
        }
        _ => None,
    }
}

fn wait_for_workspace(
    env: &Env<'_>,
    sandbox: &str,
    workspace: &str,
    condition: &str,
    timeout: Duration,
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
        if started.elapsed() >= timeout {
            return Err(ApiError::new(
                ErrorCode::OperationTimeout,
                format!(
                    "workspace {workspace} did not reach condition {condition} within {} ms",
                    timeout.as_millis()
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

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/ensure.rs"]
mod tests;
