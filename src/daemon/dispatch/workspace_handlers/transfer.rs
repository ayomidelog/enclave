//! Running commands in a workspace and moving data in and out of it.

use base64::Engine;

use super::*;

/// Register a direct CLI command so an idle sweep cannot stop the workspace
/// while the command is running.
pub(in crate::daemon::dispatch) fn dispatch_workspace_command_begin(
    params: &Value,
    config: &DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let owner_pid = params
        .get("owner_pid")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| anyhow::anyhow!("workspace.command.begin requires 'owner_pid'"))?;
    let owner_starttime = params
        .get("owner_starttime_ticks")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            anyhow::anyhow!("workspace.command.begin requires 'owner_starttime_ticks'")
        })?;
    if !crate::workspace::session_process_matches(owner_pid, Some(owner_starttime)) {
        bail!("workspace.command.begin owner process {owner_pid} is not alive or does not match its start time");
    }
    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace)?;
    let token = services.activity.begin_external(
        &metadata.sandbox_id,
        &metadata.id,
        owner_pid,
        owner_starttime,
    );
    crate::workspace::touch_activity_registry_only(
        &config.state_dir,
        &metadata.sandbox_id,
        &metadata.id,
        crate::workspace::ActivityKind::Request,
    )?;
    Ok(json!({ "lease": token, "workspace_id": metadata.id }))
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_command_end(
    params: &Value,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let token = require_param_str(params, &["lease"])?;
    Ok(json!({ "released": services.activity.end_external(token) }))
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_jobs_list(
    params: &Value,
    config: &DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace)?;
    services.activity.refresh_jobs_for_workspace(
        &config.state_dir,
        &metadata.sandbox_id,
        &metadata.id,
    )?;
    let jobs =
        workspace::jobs::list_for_workspace(&config.state_dir, &metadata.sandbox_id, &metadata.id)?;
    let jobs = match params.get("job").and_then(Value::as_str) {
        Some(job_id) => jobs.into_iter().filter(|job| job.id == job_id).collect(),
        None => jobs,
    };
    Ok(serde_json::to_value(jobs)?)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_exec(
    params: &Value,
    config: &DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
    client_stream: Option<&UnixStream>,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let cwd = params.get("cwd").and_then(Value::as_str).unwrap_or("/home");
    let strict_cwd = params
        .get("strict_cwd")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if strict_cwd {
        check_legacy_exec_cwd(&config.state_dir, sandbox, workspace_selector, cwd)?;
    }
    let command = parse_string_array(params, "command")?;
    // Scrubbing is on unless the caller turns it off, so a caller that says
    // nothing gets the safe behaviour.
    let scrub = params.get("scrub").and_then(Value::as_bool).unwrap_or(true);
    // SDKs send `timeout_ms`; honor it as the job TTL (second granularity,
    // enforced by the job reaper) when ttl_secs is not set explicitly.
    let ttl_secs = params.get("ttl_secs").and_then(Value::as_u64).or_else(|| {
        params
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .map(|ms| ms.div_ceil(1000))
    });
    let background = params
        .get("background")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stdin = parse_exec_stdin(params)?;
    let secrets = parse_exec_secrets(params)?;
    let env = parse_exec_env(params)?;
    if background && stdin.is_some() {
        bail!("background exec does not support stdin");
    }
    if background && !secrets.is_empty() {
        bail!("background exec does not support per-command secrets");
    }
    if background && !env.is_empty() {
        bail!("background exec does not support per-command environment variables");
    }

    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace_selector)?;
    let client_stream = match client_stream {
        Some(stream) if !background => Some(stream.try_clone().with_context(|| {
            format!(
                "failed to watch the client connection for workspace {} in sandbox {}",
                metadata.id, metadata.sandbox_id
            )
        })?),
        _ => None,
    };
    let _lease = if background {
        services
            .activity
            .acquire(&metadata.sandbox_id, &metadata.id)
    } else {
        services
            .activity
            .begin_request(&config.state_dir, &metadata.sandbox_id, &metadata.id)?
    };
    let keep_running = params
        .get("keep_running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if background {
        let job = workspace::spawn_workspace_command_detached(
            &config.state_dir,
            &metadata,
            cwd,
            &command,
            ttl_secs,
            keep_running,
            Arc::clone(&services.activity),
            true,
        )?;
        // The spawn already stamped the workspace; no second touch.
        return Ok(serde_json::json!({
            "job_id": job.id,
            "status": job.status,
            "pid": job.pid,
        }));
    }
    let result = workspace::exec_workspace_command_with_options(
        &config.state_dir,
        sandbox,
        workspace_selector,
        cwd,
        &command,
        workspace::WorkspaceExecOptions {
            scrub,
            ttl_secs,
            client_stream,
            stdin,
            secrets,
            env,
        },
    )?;
    // The finished record stays on disk for `workspace jobs`; the live map
    // holds running jobs only, so a finished foreground exec is not inserted.
    workspace::touch_activity(
        &config.state_dir,
        &metadata.sandbox_id,
        &metadata.id,
        workspace::ActivityKind::Process,
    )?;
    Ok(serde_json::to_value(result)?)
}

fn check_legacy_exec_cwd(
    state_dir: &std::path::Path,
    sandbox: &str,
    workspace: &str,
    cwd: &str,
) -> Result<()> {
    let invalid =
        |message: String| crate::error::coded(crate::error::ErrorCode::InvalidRequest, message);
    let Some(effective) = crate::workspace::strict_cwd_effective(cwd) else {
        return Err(invalid(format!(
            "cwd {cwd} is outside the workspace /home view"
        )));
    };
    if let Ok(metadata) = crate::workspace::workspace_metadata(state_dir, sandbox, workspace) {
        if let Some(pid) = metadata.runtime_pid {
            if !crate::workspace::cwd_reachable_in_runtime(pid, &effective) {
                return Err(invalid(format!(
                    "cwd {cwd} is not reachable in the workspace"
                )));
            }
        }
    }
    Ok(())
}

fn parse_exec_env(params: &Value) -> Result<Vec<(String, String)>> {
    let invalid =
        |message: String| crate::error::coded(crate::error::ErrorCode::InvalidRequest, message);
    let Some(value) = params.get("env") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let object = value
        .as_object()
        .ok_or_else(|| invalid("env must be an object of string values".to_string()))?;
    if object.len() > 64 {
        return Err(invalid("env may contain at most 64 entries".to_string()));
    }
    let mut env = Vec::with_capacity(object.len());
    let mut total = 0usize;
    for (name, value) in object {
        let value = value
            .as_str()
            .ok_or_else(|| invalid(format!("environment value for {name} must be a string")))?;
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return Err(invalid(
                "environment variable names must not be empty".to_string(),
            ));
        };
        if !(first.is_ascii_alphabetic() || first == '_')
            || !chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return Err(invalid(format!(
                "invalid environment variable name '{name}'"
            )));
        }
        if name.contains('\0') || value.contains('\0') {
            return Err(invalid(
                "environment entries must not contain NUL bytes".to_string(),
            ));
        }
        total = total.saturating_add(name.len()).saturating_add(value.len());
        if total > 16 * 1024 {
            return Err(invalid("environment entries exceed 16 KiB".to_string()));
        }
        env.push((name.clone(), value.to_string()));
    }
    Ok(env)
}

fn parse_exec_secrets(params: &Value) -> Result<Vec<workspace::WorkspaceExecSecret>> {
    let Some(value) = params.get("secrets") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("secrets must be an array"))?;
    if items.len() > 32 {
        bail!("at most 32 per-command secrets may be requested");
    }
    items
        .iter()
        .map(|item| {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("each secret requires a string 'name'"))?;
            let source = item
                .get("source")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("each secret requires a string 'source'"))?;
            Ok(workspace::WorkspaceExecSecret {
                name: name.to_string(),
                source: source.to_string(),
            })
        })
        .collect()
}

fn parse_exec_stdin(params: &Value) -> Result<Option<Vec<u8>>> {
    let Some(stdin) = params.get("stdin") else {
        return Ok(None);
    };
    if stdin.is_null() {
        return Ok(None);
    }
    let encoded = stdin
        .get("inline_base64")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("stdin requires 'inline_base64'"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| anyhow::anyhow!("stdin is not valid base64: {error}"))?;
    if bytes.len() > 16 * 1024 * 1024 {
        bail!("stdin exceeds 16 MiB");
    }
    Ok(Some(bytes))
}

/// Stop the command a workspace is running right now.
///
/// Resolves the workspace to its host path, then signals the process group the
/// helper published. This is the only way to stop a command the daemon started:
/// the command lives in the helper's pid namespace, so its own pid means nothing
/// on the host, but its process group is visible from both.
pub(in crate::daemon::dispatch) fn dispatch_workspace_exec_cancel(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let workspace_path =
        crate::workspace::resolve_workspace_path(&config.state_dir, sandbox, workspace_selector)?;
    let outcome = crate::workspace::cancel_workspace_command(&workspace_path)?;
    Ok(serde_json::json!({
        "cancelled": outcome.cancelled,
        "already_finished": outcome.already_finished,
    }))
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_cp(
    params: &Value,
    config: &DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
    client_stream: Option<&UnixStream>,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let src = require_param_str(params, &["src"])?;
    let dst = require_param_str(params, &["dst"])?;
    let direction = require_param_str(params, &["direction"])?;
    let gzip = params.get("gzip").and_then(Value::as_bool).unwrap_or(false);
    let overwrite = params
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let recursive = params
        .get("recursive")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let preserve_mode = params
        .get("preserve_mode")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let metadata = workspace::workspace_metadata(&config.state_dir, sandbox, workspace)?;
    // A copy can run for minutes. Hold the same activity lease a command holds
    // for its whole transfer, so an idle sweep cannot stop the runtime halfway
    // through and leave the caller with a partially copied tree.
    let _lease =
        services
            .activity
            .begin_request(&config.state_dir, &metadata.sandbox_id, &metadata.id)?;
    // The workspace layer touches activity again so direct callers share the
    // same behaviour; this request already holds the lease that prevents an
    // idle sweep during the transfer.
    let result = workspace::copy_workspace_path_with_connection(
        &config.state_dir,
        sandbox,
        workspace,
        src,
        dst,
        direction,
        workspace::CopyOptions {
            gzip,
            overwrite,
            recursive,
            preserve_mode,
            client_stream,
        },
    )?;
    Ok(serde_json::to_value(result)?)
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_logs(
    params: &Value,
    config: &DaemonConfig,
) -> Result<Value> {
    let sandbox = require_param_str(params, &["sandbox", "sandbox_id"])?;
    let workspace_selector = require_param_str(params, &["workspace", "workspace_id", "name"])?;
    let tail = params
        .get("tail")
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let offset = params.get("offset").and_then(Value::as_u64);
    let stream_id = params.get("stream_id").and_then(Value::as_str);
    let result = workspace::workspace_logs(
        &config.state_dir,
        sandbox,
        workspace_selector,
        tail,
        offset,
        stream_id,
    )?;
    Ok(serde_json::to_value(result)?)
}
