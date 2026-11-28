use std::time::Duration;

use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::daemon::lease_manager::LeaseTarget;

use super::handlers::Env;

pub(super) fn list(env: &Env<'_>) -> Result<Value, ApiError> {
    serde_json::to_value(env.services.lease_manager.list()).map_err(internal)
}

pub(super) fn acquire(body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    let target = body
        .get("target")
        .and_then(|target| serde_json::from_value::<LeaseTarget>(target.clone()).ok())
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'target' object"))?;
    if target.sandbox.is_none() && target.workspace.is_none() {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "lease target must name a sandbox or workspace",
        ));
    }
    let holder = body
        .get("holder")
        .and_then(Value::as_str)
        .unwrap_or("unnamed")
        .to_string();
    let ttl = body
        .get("ttl_ms")
        .and_then(Value::as_u64)
        .map(Duration::from_millis);
    let on_release = body
        .get("on_release")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|error| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("invalid 'on_release': {error}"),
            )
        })?
        .unwrap_or_default();
    let uid = body.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32;
    serde_json::to_value(
        env.services
            .lease_manager
            .acquire(uid, target, holder, ttl, on_release),
    )
    .map_err(internal)
}

pub(super) fn get(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .list()
        .into_iter()
        .find(|lease| lease.lease_id == id)
        .ok_or_else(|| not_found(id))?;
    serde_json::to_value(lease).map_err(internal)
}

pub(super) fn renew(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .renew(id)
        .ok_or_else(|| not_found(id))?;
    serde_json::to_value(lease).map_err(internal)
}

pub(super) fn release(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .release(id)
        .ok_or_else(|| not_found(id))?;
    let action = lease.on_release.workspaces.clone();
    if action == "keep" {
        return Ok(json!({ "lease_id": id, "released": true, "action": "keep" }));
    }
    if action != "stop" && action != "destroy" && action != "pause" {
        return Ok(json!({
            "lease_id": id,
            "released": true,
            "action": "keep",
            "warning": format!("unknown on_release action {action}; kept"),
        }));
    }
    if lease.on_release.if_last.as_deref() == Some("if_last")
        && env
            .services
            .lease_manager
            .blocking_lease(
                lease.target.sandbox.as_deref(),
                lease.target.workspace.as_deref(),
            )
            .is_some()
    {
        return Ok(json!({
            "lease_id": id,
            "released": true,
            "action": "keep",
            "because": "another lease is still live",
        }));
    }
    let (sandbox, workspace) = (lease.target.sandbox.clone(), lease.target.workspace.clone());
    let result =
        super::handlers::run_release_action(env, &action, sandbox.as_deref(), workspace.as_deref());
    match result {
        Ok(value) => Ok(json!({
            "lease_id": id,
            "released": true,
            "action": action,
            "result": value,
        })),
        Err(error) => Ok(json!({
            "lease_id": id,
            "released": true,
            "action": action,
            "error": error,
        })),
    }
}

fn not_found(id: &str) -> ApiError {
    ApiError::new(
        ErrorCode::OperationNotFound,
        format!("lease {id} was not found"),
    )
    .with_details(json!({ "lease_id": id }))
}

fn internal(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, error.to_string())
}
