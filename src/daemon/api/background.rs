//! Mutations accepted with `?async=true` and run after the `202` response.

use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use enclave_protocol::http::HttpRequest;
use enclave_protocol::version::CLIENT_HEADER;
use enclave_protocol::{ApiError, Envelope, ErrorCode};
use serde_json::Value;

use crate::audit::NewEntry;
use crate::daemon::events;
use crate::daemon::services::DaemonServices;
use crate::daemon::DaemonConfig;
use crate::metrics as telemetry;
use crate::operation;

use super::handlers;
use super::routes::Route;

pub(super) struct Request {
    pub(super) route: Route,
    pub(super) http: HttpRequest,
    pub(super) body: Value,
    pub(super) project: String,
    pub(super) operation_id: String,
    pub(super) target: String,
    pub(super) peer_uid: u32,
    pub(super) peer: Option<(u32, i32)>,
    pub(super) connection: Option<u64>,
}

/// Persist the queued record, start the worker, and return the operation.
pub(super) fn spawn(
    request: Request,
    config: &DaemonConfig,
    services: &DaemonServices,
    shutdown: &Arc<AtomicBool>,
) -> Result<Value, ApiError> {
    let kind = request.route.operation_kind();
    let record = operation::queue_record(
        &config.state_dir,
        &request.project,
        &request.operation_id,
        kind,
        &request.target,
        request.peer_uid,
    )
    .map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to record operation: {error:#}"),
        )
    })?;
    let operation = serde_json::to_value(super::operations::to_api(record)).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to encode operation: {error}"),
        )
    })?;

    let guard = services.active_operations.begin(
        &request.operation_id,
        kind,
        &request.target,
        &request.project,
        request.peer_uid,
        false,
    );
    let cancellation = guard.cancellation_token();
    let operation_id = request.operation_id.clone();
    let project = request.project.clone();
    let state_dir = config.state_dir.clone();
    let config = config.clone();
    let services = services.clone();
    let shutdown = Arc::clone(shutdown);
    if let Err(error) = std::thread::Builder::new()
        .name(format!("enclave-{}", &operation_id[..8]))
        .spawn(move || run(request, &config, &services, &shutdown, guard, cancellation))
    {
        // The queued record was already persisted: finish it failed
        // instead of leaving a permanently queued operation behind.
        let _ = operation::finish_record(
            &state_dir,
            &project,
            &operation_id,
            Some((
                ErrorCode::Internal.as_str(),
                "failed to start background operation",
            )),
            None,
        );
        return Err(ApiError::new(
            ErrorCode::Internal,
            format!("failed to start background operation: {error}"),
        ));
    }
    Ok(operation)
}

fn run(
    request: Request,
    config: &DaemonConfig,
    services: &DaemonServices,
    shutdown: &Arc<AtomicBool>,
    guard: crate::daemon::active_operations::ActiveOperationGuard,
    cancellation: Arc<AtomicBool>,
) {
    let _project = crate::project::ProjectScope::enter(Some(&request.project));
    operation::set_current(Some(request.operation_id.clone()));
    operation::set_actor(Some(request.peer_uid));
    operation::set_peer(request.peer);
    operation::set_connection(request.connection);
    let _clear = super::response::ClearOperationOnDrop;
    let _cancellation = operation::CancellationScope::enter(Some(cancellation));
    let started = Instant::now();

    events::operation_started(
        &services.events,
        &request.operation_id,
        request.route.operation_kind(),
        request.route.sandbox(),
        request.route.workspace(),
    );
    let broker = Arc::clone(&services.events);
    let operation_id = request.operation_id.clone();
    let kind = request.route.operation_kind();
    let sandbox = request.route.sandbox().map(str::to_string);
    let workspace = request.route.workspace().map(str::to_string);
    let observer = Rc::new(move |phase: &str| {
        events::operation_phase(
            &broker,
            &operation_id,
            kind,
            sandbox.as_deref(),
            workspace.as_deref(),
            phase,
        );
    });
    let env = handlers::Env {
        config,
        shutdown,
        services,
        stream: None,
        peer_uid: request.peer_uid,
    };
    let executed = operation::with_phase_observer(Some(observer), || {
        handlers::execute(&request.route, &request.http, &request.body, &env)
    });

    let (summary, error) = match &executed {
        Ok(data) => (Some(super::response::operation_result(data)), None),
        Err(error) => (None, Some((error.code.as_str(), error.message.as_str()))),
    };
    if let Err(error) = operation::finish_record(
        &config.state_dir,
        &request.project,
        &request.operation_id,
        error,
        summary,
    ) {
        tracing::warn!("failed to finish background operation record: {error:#}");
    }

    let outcome = match &executed {
        Ok(data) => Ok((
            200,
            serde_json::to_value(Envelope::success(
                request.operation_id.clone(),
                data.clone(),
            ))
            .unwrap_or(Value::Null),
            false,
        )),
        Err(error) => Ok((
            error.status(),
            serde_json::to_value(Envelope::<Value>::failure(
                request.operation_id.clone(),
                error.clone(),
            ))
            .unwrap_or(Value::Null),
            false,
        )),
    };
    super::response::publish_outcome(
        &request.route,
        &request.operation_id,
        &services.events,
        &outcome,
    );
    let result = if executed.is_ok() {
        "succeeded"
    } else if matches!(
        &executed,
        Err(error) if error.code == ErrorCode::OperationCancelled
    ) {
        "cancelled"
    } else {
        "failed"
    };
    telemetry::operation_finished(request.route.operation_kind(), result, started.elapsed());
    let code = match &executed {
        Ok(_) => None,
        Err(error) => Some(error.code.as_str()),
    };
    if let Err(error) = services.audit.append(NewEntry {
        actor_uid: request.peer_uid,
        actor_gid: request.peer.map(|(gid, _)| gid),
        client: request.http.header(CLIENT_HEADER),
        connection: request.connection,
        action: request.route.operation_kind(),
        target: &request.target,
        operation_id: Some(&request.operation_id),
        result,
        error_code: code,
        details: None,
    }) {
        tracing::warn!("failed to append audit entry: {error:#}");
    }
    drop(guard);
}
