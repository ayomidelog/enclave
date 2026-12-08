//! Starting many workspaces at once, and the retry that makes it idempotent.
//!
//! A batch start runs the items on a bounded pool of threads, because the work
//! is dominated by host commands and mounts. Each item reports its own outcome,
//! so one failure does not hide the rest.

use super::*;

pub(in crate::daemon::dispatch) fn dispatch_workspace_start_many(
    params: &Value,
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let specs = params
        .get("workspaces")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("missing 'workspaces' array"))?
        .clone();
    if specs.is_empty() {
        return Ok(json!([]));
    }

    // The default is one start per core, and the sweep that would justify a
    // different rule found nothing to justify one. On a four-CPU host the eight-
    // workspace fixture booted in 1.54 s at four workers, 1.40 s at eight, and
    // 1.65 s at sixteen, each the median of three runs; the differences are inside
    // the spread of the fixture itself, and the sixteen-worker runs were the widest.
    // So the count stays proportional to the host rather than becoming a constant,
    // because on a host with sixteen cores sixteen starts are not oversubscribed.
    // The environment override exists for a caller who has measured their own host.
    let workers = crate::parallel::worker_count(
        "ENCLAVE_UP_WORKERS",
        specs.len(),
        crate::parallel::parallelism(),
    );
    let project = crate::project::current();
    // The workers inherit the request's cancellation and caller context: without
    // the token a cancelled batch keeps launching, and without the actor the
    // admission checks inside each item cannot tell who asked. The operation id
    // itself is deliberately not inherited: each item journals under its own id,
    // and sharing the request's would make every item overwrite one file.
    let cancel_token = crate::operation::cancellation_token();
    let actor = crate::operation::actor();
    let peer = crate::operation::peer();
    let connection = crate::operation::connection();
    let results = crate::parallel::map_bounded(specs, workers, |spec| {
        let _project = crate::project::ProjectScope::enter(Some(&project));
        let _cancel = crate::operation::CancellationScope::enter(cancel_token.clone());
        crate::operation::set_actor(actor);
        crate::operation::set_peer(peer);
        crate::operation::set_connection(connection);
        dispatch_workspace_start_many_item(&spec, config, port_publisher, services)
    });

    let mut output = Vec::with_capacity(results.len());
    for (index, result) in results.into_iter().enumerate() {
        let result =
            result.ok_or_else(|| anyhow::anyhow!("workspace batch item did not complete"))?;
        output.push(match result {
            Ok(value) => json!({ "index": index, "ok": true, "result": value }),
            Err(error) => json!({
                "index": index,
                "ok": false,
                "error": format!("{error:#}"),
            }),
        });
    }
    Ok(Value::Array(output))
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_start_many_item(
    spec: &Value,
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let started = match dispatch_workspace_create(spec, config, port_publisher) {
        Ok(result) => result,
        Err(error) => {
            let sandbox = require_param_str(spec, &["sandbox_id"])?;
            let workspace = require_param_str(spec, &["name"])?;
            let exists = workspace::list_workspaces(&config.state_dir, Some(sandbox))?
                .iter()
                .any(|item| item.name == workspace || item.id == workspace);
            if !exists {
                return Err(error);
            }
            let update = existing_workspace_update(spec, sandbox, workspace);
            dispatch_workspace_update(&update, config, port_publisher)?;
            dispatch_workspace_target(
                &json!({ "sandbox": sandbox, "workspace": workspace }),
                config,
                "start",
                port_publisher,
                services,
            )?
        }
    };

    if let Some(run_command) = spec.get("run").and_then(Value::as_str) {
        let _timer = crate::perf::Timer::new("workspace.start_many.run");
        let metadata: workspace::WorkspaceMetadata = serde_json::from_value(started.clone())?;
        let job = workspace::spawn_workspace_command_detached(
            &config.state_dir,
            &metadata,
            "/home",
            &["sh".to_string(), "-c".to_string(), run_command.to_string()],
            spec.get("run_ttl_secs").and_then(Value::as_u64),
            spec.get("run_keep_running")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            Arc::clone(&services.activity),
        )
        .with_context(|| {
            format!(
                "failed to launch run command for workspace '{}'",
                metadata.name
            )
        })?;
        workspace::touch_activity(
            &config.state_dir,
            &metadata.sandbox_id,
            &metadata.id,
            workspace::ActivityKind::Process,
        )?;
        services.activity.update_job(job);
    }
    Ok(started)
}

/// Translate a `workspace.start_many` item into a `workspace.update` request
/// for a workspace that already exists.
///
/// The two requests share parameter names but not semantics. A start item
/// carries the declared definition, including `disk_mb`, while an update
/// cannot change an existing disk allocation at all. Forwarding the declared
/// size would make every `up` after a `down` fail for quota-backed workspaces.
pub(in crate::daemon::dispatch) fn existing_workspace_update(
    spec: &Value,
    sandbox: &str,
    workspace: &str,
) -> Value {
    let mut update = spec.clone();
    let Some(object) = update.as_object_mut() else {
        return update;
    };
    for key in [
        "cpu_seconds",
        "cpu_percent",
        "memory_mb",
        "max_procs",
        "max_open_files",
        "keep_running",
        "idle_stop_after_secs",
        "destroy_after_secs",
        "path",
    ] {
        if object.get(key).is_some_and(Value::is_null) {
            object.remove(key);
        }
    }
    object.remove("disk_mb");
    object.insert("sandbox".to_string(), Value::String(sandbox.to_string()));
    object.insert(
        "workspace".to_string(),
        Value::String(workspace.to_string()),
    );
    update
}
