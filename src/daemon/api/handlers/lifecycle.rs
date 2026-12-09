use super::*;

pub(super) fn daemon_stop(env: &Env<'_>) -> Result<Value, ApiError> {
    env.shutdown
        .store(true, std::sync::atomic::Ordering::SeqCst);
    crate::daemon::shutdown::SIGNAL_SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    crate::daemon::shutdown::wake_shutdown_wait();
    Ok(json!({ "status": "shutting_down" }))
}

pub(super) fn drain(env: &Env<'_>, body: &Value) -> Result<Value, ApiError> {
    let timeout_ms = body
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(30_000)
        .clamp(1, 300_000);
    let cancel = body.get("cancel").and_then(Value::as_bool).unwrap_or(false);
    env.services
        .draining
        .store(true, std::sync::atomic::Ordering::SeqCst);
    if cancel {
        for operation in env.services.active_operations.in_flight() {
            env.services.active_operations.request_cancel(&operation.id);
        }
    }
    let remaining = env
        .services
        .active_operations
        .wait_for_drain(Duration::from_millis(timeout_ms));
    Ok(json!({
        "draining": true,
        "timeout_ms": timeout_ms,
        "remaining": remaining
            .iter()
            .map(|operation| operation.describe())
            .collect::<Vec<_>>(),
    }))
}
