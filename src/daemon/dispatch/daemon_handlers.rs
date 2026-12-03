//! The daemon's own requests: health, doctor, init, and shutdown.
//!
//! These act on the daemon rather than on a sandbox or a workspace, so they take
//! the services and the shutdown flag instead of a selector.

use super::*;

pub(super) fn dispatch_daemon_health(
    config: &DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let project = crate::project::current();
    let default = project == crate::project::DEFAULT_PROJECT;
    let active = services
        .active_operations
        .in_flight()
        .into_iter()
        .filter(|operation| default || operation.project == project)
        .map(|operation| operation.describe())
        .collect::<Vec<_>>();
    let last = if default {
        crate::operation::latest(&config.state_dir)?
    } else {
        crate::operation::latest_for(&config.state_dir, &project)?
    };
    let draining = services.draining.load(std::sync::atomic::Ordering::SeqCst);
    let mut health = json!({
        "status": if draining { "draining" } else { "ok" },
        "draining": draining,
        "pid": std::process::id(),
        "active_operations": active,
        "last_operation": last,
    });
    if default {
        health["state_dir"] = json!(config.state_dir.to_string_lossy());
        health["socket_path"] = json!(config.socket_path.to_string_lossy());
        health["deadlines"] = crate::deadlines::describe_all();
        health["metrics"] = crate::perf::metrics();
    }
    Ok(health)
}

pub(super) fn dispatch_daemon_doctor(
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    // The daemon owns the port publisher and the running operations, so this is
    // the one caller that can report a published listener no running workspace is
    // using and tell a live operation apart from one whose daemon died.
    let daemon = crate::doctor::DaemonState {
        port_publisher,
        active_operations: services.active_operations.as_ref(),
        activity: services.activity.as_ref(),
        policy: services.policy.as_ref(),
        leases: services.leases.as_ref(),
    };
    let report = crate::doctor::run_doctor(&config.state_dir, Some(&daemon))?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn dispatch_daemon_doctor_repair(
    config: &DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let daemon = crate::doctor::DaemonState {
        port_publisher: &services.port_publisher,
        active_operations: services.active_operations.as_ref(),
        activity: services.activity.as_ref(),
        policy: services.policy.as_ref(),
        leases: services.leases.as_ref(),
    };
    let report = crate::doctor::repair_doctor_with_policy(
        &config.state_dir,
        &config.socket_path,
        Some(&daemon),
    )?;
    Ok(serde_json::to_value(report)?)
}

pub(super) fn dispatch_init(config: &DaemonConfig) -> Result<Value> {
    sandbox::init_storage(&config.state_dir)?;
    Ok(json!({
        "state_dir": config.state_dir.to_string_lossy(),
        "socket_path": config.socket_path.to_string_lossy(),
    }))
}

/// Ask the daemon to stop serving.
///
/// The flag is what the accept loop and the workers read. The wake is what makes
/// the loop notice without waiting for its poll interval: this runs on a worker
/// thread, so no signal is delivered to the loop.
pub(super) fn dispatch_shutdown(shutdown: &Arc<AtomicBool>) -> Result<Value> {
    shutdown.store(true, Ordering::SeqCst);
    crate::daemon::shutdown::SIGNAL_SHUTDOWN.store(true, Ordering::SeqCst);
    crate::daemon::shutdown::wake_shutdown_wait();
    Ok(json!({"status": "shutting_down"}))
}

pub(super) fn dispatch_audit_list(
    params: &Value,
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    let since = params.get("since").and_then(Value::as_u64);
    let action = params.get("action").and_then(Value::as_str);
    let actor = params
        .get("actor")
        .and_then(Value::as_u64)
        .map(|value| {
            u32::try_from(value).map_err(|_| anyhow::anyhow!("audit actor must be a 32-bit uid"))
        })
        .transpose()?;
    let operation_id = params.get("operation_id").and_then(Value::as_str);
    Ok(serde_json::to_value(services.audit.list(
        since,
        action,
        actor,
        operation_id,
        &crate::project::current(),
    )?)?)
}

pub(super) fn dispatch_audit_verify(
    services: &crate::daemon::services::DaemonServices,
) -> Result<Value> {
    Ok(serde_json::to_value(
        services.audit.verify(&crate::project::current())?,
    )?)
}
