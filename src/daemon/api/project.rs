use std::path::PathBuf;

use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::enclavefile::{self, Enclavefile};

use super::error::Target;
use super::handlers::{body_object, Env};

pub(super) fn up(body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    let enclavefile = load(body, env)?;
    let sandbox = enclavefile.sandbox.name.clone();
    let existing = match env.call(
        Target::Sandbox,
        Some(&sandbox),
        None,
        "sandbox.status",
        json!({ "sandbox": sandbox }),
    ) {
        Ok(_) => true,
        Err(error) if error.code == ErrorCode::SandboxNotFound => false,
        Err(error) => return Err(error),
    };

    if existing {
        env.call(
            Target::Sandbox,
            Some(&sandbox),
            None,
            "sandbox.start",
            json!({ "sandbox": sandbox }),
        )?;
        env.call(
            Target::Sandbox,
            Some(&sandbox),
            None,
            "sandbox.update",
            json!({
                "sandbox": sandbox,
                "memory_mb": enclavefile.sandbox.memory_mb,
                "cpu_percent": enclavefile.sandbox.cpu_percent,
                "max_procs": enclavefile.sandbox.max_procs,
                "disk_mb": enclavefile.sandbox.disk_mb,
                "max_running_workspaces": enclavefile.sandbox.max_running_workspaces,
            }),
        )?;
    } else {
        env.call(
            Target::Sandbox,
            Some(&sandbox),
            None,
            "sandbox.create",
            json!({
                "name": sandbox,
                "suite": enclavefile.sandbox.suite,
                "mirror": enclavefile.sandbox.mirror,
                "bootstrap_method": enclavefile.sandbox.bootstrap_method.to_string(),
                "memory_mb": enclavefile.sandbox.memory_mb,
                "cpu_percent": enclavefile.sandbox.cpu_percent,
                "max_procs": enclavefile.sandbox.max_procs,
                "disk_mb": enclavefile.sandbox.disk_mb,
                "max_running_workspaces": enclavefile.sandbox.max_running_workspaces,
            }),
        )?;
    }

    for (index, command) in enclavefile.sandbox.setup.iter().enumerate() {
        env.call(
            Target::Sandbox,
            Some(&sandbox),
            None,
            "sandbox.exec_setup",
            json!({
                "sandbox": sandbox,
                "command": command,
                "setup_commands": enclavefile.sandbox.setup,
                "setup_index": index,
            }),
        )?;
    }

    let sandbox_only = body
        .get("sandbox_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if sandbox_only {
        return Ok(json!({
            "environment": "up",
            "sandbox": sandbox,
            "sandbox_only": true,
            "changed": !existing,
        }));
    }

    let selected = selected_names(&enclavefile, body.get("workspaces"))?;
    let start = !body
        .get("no_start_workspaces")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let definitions = enclavefile
        .workspace
        .values()
        .filter(|workspace| selected.iter().any(|name| name == &workspace.name))
        .map(|workspace| {
            json!({
                "sandbox_id": sandbox,
                "name": workspace.name,
                "path": workspace.workspace_dir.as_ref().or(workspace.path.as_ref()),
                "cpu_seconds": workspace.cpu_seconds,
                "cpu_percent": workspace.cpu_percent,
                "memory_mb": workspace.memory_mb,
                "max_procs": workspace.max_procs,
                "max_open_files": workspace.max_open_files,
                "disk_mb": workspace.disk_mb,
                "clear_tmp_on_restart": workspace.clear_tmp_on_restart,
                "keep_running": workspace.keep_running,
                "idle_stop_after_secs": workspace.idle_stop_after_secs,
                "destroy_after_secs": workspace.destroy_after_secs,
                "run_ttl_secs": workspace.run_ttl_secs,
                "run_keep_running": workspace.run_keep_running,
                "auth": workspace.auth,
                "owner": workspace.owner,
                "env_tokens": workspace.env_tokens,
                "ports": workspace.ports,
                "run": workspace.run,
            })
        })
        .collect::<Vec<_>>();

    if start {
        env.call(
            Target::Workspace,
            Some(&sandbox),
            None,
            "workspace.start_many",
            json!({ "workspaces": definitions }),
        )?;
    } else {
        for definition in definitions {
            let name = definition["name"].as_str().unwrap_or_default().to_string();
            let status = env.call(
                Target::Workspace,
                Some(&sandbox),
                Some(&name),
                "workspace.status",
                json!({ "sandbox": sandbox, "workspace": name }),
            );
            if status.is_err() {
                env.call(
                    Target::Workspace,
                    Some(&sandbox),
                    Some(&name),
                    "workspace.create",
                    definition,
                )?;
            }
        }
    }

    Ok(json!({
        "environment": "up",
        "sandbox": sandbox,
        "sandbox_only": false,
        "started_workspaces": start,
        "changed": true,
    }))
}

pub(super) fn down(body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    let enclavefile = load(body, env)?;
    let sandbox = enclavefile.sandbox.name;
    match env.call(
        Target::Sandbox,
        Some(&sandbox),
        None,
        "sandbox.stop",
        json!({ "sandbox": sandbox }),
    ) {
        Ok(_) => Ok(json!({
            "environment": "down",
            "sandbox": sandbox,
            "changed": true,
        })),
        Err(error) if error.code == ErrorCode::SandboxNotFound => Ok(json!({
            "environment": "down",
            "sandbox": sandbox,
            "changed": false,
        })),
        Err(error) => Err(error),
    }
}

fn load(body: &Value, env: &Env<'_>) -> Result<Enclavefile, ApiError> {
    if let Some(file) = body.get("file").and_then(Value::as_str) {
        // The daemon must not read arbitrary host paths on a caller's say-so
        // (remote callers could probe the filesystem via parse errors):
        // the file must live under the daemon's cwd or its state directory.
        let requested = PathBuf::from(file);
        let canonical = std::fs::canonicalize(&requested).map_err(|error| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("failed to read Enclavefile {file}: {error}"),
            )
        })?;
        let allowed = [std::env::current_dir(), Ok(env.config.state_dir.clone())]
            .into_iter()
            .flatten()
            .filter_map(|root| std::fs::canonicalize(&root).ok())
            .any(|root| canonical.starts_with(&root));
        if !allowed {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Enclavefile path '{file}' is outside the daemon's working and state directories"
                ),
            ));
        }
        return enclavefile::load_enclavefile(&canonical)
            .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")));
    }
    if let Some(toml) = body.get("toml").and_then(Value::as_str) {
        return enclavefile::parse_enclavefile(toml)
            .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")));
    }
    if let Some(parsed) = body.get("enclavefile") {
        return serde_json::from_value(parsed.clone()).map_err(|error| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid Enclavefile body: {error}"),
            )
        });
    }
    let object = body_object(body);
    if object.contains_key("sandbox") {
        return serde_json::from_value(body.clone()).map_err(|error| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid Enclavefile body: {error}"),
            )
        });
    }
    Err(ApiError::new(
        ErrorCode::InvalidArgument,
        "provide 'file', 'toml', or 'enclavefile'",
    ))
}

fn selected_names(
    enclavefile: &Enclavefile,
    selector: Option<&Value>,
) -> Result<Vec<String>, ApiError> {
    let Some(selector) = selector else {
        return Ok(enclavefile
            .workspace
            .values()
            .map(|workspace| workspace.name.clone())
            .collect());
    };
    let values = selector.as_array().ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            "'workspaces' must be an array of names",
        )
    })?;
    let mut selected = Vec::new();
    for value in values {
        let name = value.as_str().ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                "'workspaces' entries must be strings",
            )
        })?;
        let matched = enclavefile
            .workspace
            .iter()
            .find(|(key, workspace)| key.as_str() == name || workspace.name == name)
            .map(|(_, workspace)| workspace.name.clone())
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::InvalidArgument,
                    format!("workspace '{name}' is not declared in the Enclavefile"),
                )
            })?;
        if !selected.contains(&matched) {
            selected.push(matched);
        }
    }
    Ok(selected)
}
