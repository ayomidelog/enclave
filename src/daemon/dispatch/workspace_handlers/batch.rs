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
    super::batch_driver::dispatch_workspace_start_many_phased(
        specs,
        config,
        port_publisher,
        services,
        workers,
    )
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
