use std::io::Read;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::daemon::lease_manager::{LeaseTarget, OnRelease};

use super::handlers::Env;

pub(super) fn list(env: &Env<'_>) -> Result<Value, ApiError> {
    serde_json::to_value(
        env.services
            .lease_manager
            .list_for(crate::project::current().as_str()),
    )
    .map_err(internal)
}

pub(super) fn acquire(body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    let target = body
        .get("target")
        .and_then(|target| serde_json::from_value::<LeaseTarget>(target.clone()).ok())
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'target' object"))?;
    if target.sandbox.is_none() && target.workspace.is_none() && target.project.is_none() {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "lease target must name a project, sandbox, or workspace",
        ));
    }
    if let Some(project) = target.project.as_deref() {
        if target.sandbox.is_some() || target.workspace.is_some() {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                "a project lease target cannot also name a sandbox or workspace",
            ));
        }
        if project != crate::project::current() {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                "a lease can only attach to the current project",
            ));
        }
    }
    if let Some(sandbox) = target.sandbox.as_deref() {
        super::super::project_scope::ensure_resource(
            &env.config.state_dir,
            &json!({ "sandbox": sandbox }),
        )
        .map_err(|error| {
            super::error::from_internal(
                &error,
                &super::error::Context {
                    target: super::error::Target::Sandbox,
                    sandbox: Some(sandbox),
                    workspace: None,
                    action: "lease.acquire",
                },
            )
        })?;
    } else if let Some(workspace) = target.workspace.as_deref() {
        let exists = crate::workspace::list_workspaces(&env.config.state_dir, None)
            .map_err(internal_anyhow)?
            .iter()
            .any(|entry| entry.id == workspace || entry.name == workspace);
        if !exists {
            return Err(ApiError::new(
                ErrorCode::WorkspaceNotFound,
                format!("workspace '{workspace}' was not found in this project"),
            ));
        }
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
    let on_release: OnRelease = body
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
    if !crate::daemon::lease_release::is_valid_action(&on_release.workspaces) {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "invalid 'on_release.workspaces': expected keep, stop, pause, or destroy, got '{}'",
                on_release.workspaces
            ),
        ));
    }
    if let Some(follow_up) = on_release.if_last.as_deref() {
        if !crate::daemon::lease_release::is_valid_action(follow_up) {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "invalid 'on_release.if_last': expected keep, stop, pause, or destroy, got '{follow_up}'"
                ),
            ));
        }
    }
    let uid = body.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let connection_bound = body
        .get("bind")
        .or_else(|| body.get("connection_bound"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let view = env
        .services
        .lease_manager
        .acquire(crate::daemon::lease_manager::LeaseRequest {
            uid,
            target,
            holder,
            ttl,
            on_release,
            connection_bound,
            project: crate::project::current(),
        });
    env.services.events.publish(
        enclave_protocol::EventType::LeaseAcquired,
        view.target.sandbox.clone(),
        view.target.workspace.clone(),
        None,
        json!({
            "lease_id": view.lease_id,
            "holder": view.holder,
            "connection_bound": view.connection_bound,
        }),
    );
    serde_json::to_value(view).map_err(internal)
}

pub(super) fn get(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .list_for(crate::project::current().as_str())
        .into_iter()
        .find(|lease| lease.lease_id == id)
        .ok_or_else(|| not_found(id))?;
    serde_json::to_value(lease).map_err(internal)
}

pub(super) fn renew(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .renew_for(id, &crate::project::current())
        .ok_or_else(|| not_found(id))?;
    serde_json::to_value(lease).map_err(internal)
}

pub(super) fn release(id: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let lease = env
        .services
        .lease_manager
        .release_for(id, &crate::project::current())
        .ok_or_else(|| not_found(id))?;
    let outcome = crate::daemon::lease_release::release(env.config, env.services, &lease);
    env.services.events.publish(
        enclave_protocol::EventType::LeaseReleased,
        lease.target.sandbox.clone(),
        lease.target.workspace.clone(),
        None,
        json!({
            "lease_id": lease.lease_id,
            "holder": lease.holder,
            "reason": "released",
            "release": outcome,
        }),
    );
    Ok(outcome)
}

pub(super) fn spawn_connection_monitor(
    config: crate::daemon::DaemonConfig,
    services: crate::daemon::services::DaemonServices,
    lease_id: String,
    mut stream: UnixStream,
) {
    let _ = std::thread::Builder::new()
        .name(format!("enclave-lease-{lease_id}"))
        .spawn(move || {
            let mut buffer = [0_u8; 64];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let Some(lease) = services.lease_manager.release(&lease_id) else {
                return;
            };
            let release = crate::daemon::lease_release::release(&config, &services, &lease);
            tracing::info!(
                lease = %lease.lease_id,
                holder = %lease.holder,
                "connection-bound lease released after disconnect"
            );
            services.events.publish(
                enclave_protocol::EventType::LeaseReleased,
                lease.target.sandbox.clone(),
                lease.target.workspace.clone(),
                None,
                json!({
                    "lease_id": lease.lease_id,
                    "holder": lease.holder,
                    "reason": "connection_closed",
                    "release": release,
                }),
            );
        });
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

fn internal_anyhow(error: anyhow::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, format!("{error:#}"))
}
