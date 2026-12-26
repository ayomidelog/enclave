use std::io::{BufReader, Cursor, Read};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use enclave_protocol::http::{HttpRequest, HttpResponse, Method};
use enclave_protocol::version::{
    CLIENT_HEADER, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_HEADER_BYTES, PROJECT_HEADER,
    PROTOCOL_HEADER,
};
use enclave_protocol::{ApiError, Envelope, ErrorCode};
use serde_json::Value;

use crate::audit::NewEntry;
use crate::metrics as telemetry;
use crate::operation;

use super::super::services::DaemonServices;
use super::super::{events, DaemonConfig};
use super::audit::audit_details;
use super::auth::{authorize, AuthContext};
use super::response::{
    draining_error, failure, operation_result, outcome_result, parse_body, publish_outcome,
    write_response, ClearOperationOnDrop,
};
use super::{
    audit, background, exec_stream, files, framed, handlers, idempotency, leases, metrics, network,
    routes, stream,
};

mod buffered;
mod file;
mod finish;
mod raw;
mod spawn;
mod upgrade;

pub(crate) enum Processed {
    Buffered(HttpResponse),
    Streamed,
}

pub(crate) fn handle_http(
    stream: &mut UnixStream,
    first_line: String,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &DaemonServices,
    peer_uid: u32,
    remote: bool,
) -> Result<()> {
    let _request_total = crate::perf::Timer::request("daemon.request");
    let cloned = stream
        .try_clone()
        .context("failed to clone request stream")?;
    let prefix = Cursor::new(first_line.into_bytes());
    let mut reader = BufReader::new(prefix.chain(cloned));
    let request = match HttpRequest::parse(
        &mut reader,
        DEFAULT_MAX_HEADER_BYTES,
        DEFAULT_MAX_BODY_BYTES,
    ) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(error) => {
            let response = failure(
                operation::new_id(),
                ApiError::new(ErrorCode::InvalidArgument, error.to_string()),
            );
            write_response(stream, response)?;
            return Ok(());
        }
    };
    stream
        .set_read_timeout(None)
        .context("failed to clear the request deadline")?;

    match process(
        &request, config, shutdown, services, stream, peer_uid, remote,
    ) {
        Processed::Buffered(response) => write_response(stream, response),
        Processed::Streamed => Ok(()),
    }
}

fn process(
    request: &HttpRequest,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &DaemonServices,
    stream: &mut UnixStream,
    peer_uid: u32,
    remote: bool,
) -> Processed {
    // A caller may name the operation so it can cancel or wait on it before
    // the first response arrives; anything that is not a plain UUID is
    // ignored in favor of a fresh id.
    let operation_id = request
        .header(enclave_protocol::version::OPERATION_HEADER)
        .filter(|id| operation::is_valid_id(id))
        .map(str::to_string)
        .unwrap_or_else(operation::new_id);
    operation::set_current(Some(operation_id.clone()));
    let _clear = ClearOperationOnDrop;

    if let Err(range) = enclave_protocol::version::check_header(request.header(PROTOCOL_HEADER)) {
        let version = request.header(PROTOCOL_HEADER).unwrap_or("?");
        return Processed::Buffered(failure(
            operation_id,
            ApiError::new(
                ErrorCode::UnsupportedSchemaVersion,
                format!("unsupported protocol version {version}; this daemon serves v1"),
            )
            .with_details(serde_json::json!({ "min": range.min, "max": range.max })),
        ));
    }

    let body = match parse_body(request) {
        Ok(body) => body,
        Err(error) => return Processed::Buffered(failure(operation_id, error)),
    };

    let project = request
        .header(PROJECT_HEADER)
        .filter(|name| !name.is_empty())
        .unwrap_or(crate::project::DEFAULT_PROJECT)
        .to_string();
    let _project = crate::project::ProjectScope::enter(Some(&project));
    let mut route = match routes::Route::parse(request.method, &request.path) {
        Ok(route) => route,
        Err(error) => return Processed::Buffered(failure(operation_id, error)),
    };
    // `?follow=true` upgrades the decision-log reads to their framed
    // streams; the stream routes carry the same read actions, so auth
    // below judges identically.
    if request
        .query
        .get("follow")
        .is_some_and(|value| value == "true")
    {
        route = match route {
            routes::Route::WorkspaceNetworkLog(sandbox, workspace) => {
                routes::Route::WorkspaceNetworkLogStream(sandbox, workspace)
            }
            routes::Route::NetworkLog => routes::Route::NetworkLogStream,
            other => other,
        };
    }

    let client = request.header(CLIENT_HEADER);
    let auth = AuthContext {
        route: &route,
        body: &body,
        config,
        services,
        operation_id: &operation_id,
        project: &project,
        peer_uid,
        client,
    };
    let peer_uid = match authorize(&auth) {
        Ok(uid) => uid,
        Err(response) => return Processed::Buffered(response),
    };
    operation::set_actor(Some(peer_uid));
    operation::set_sandbox(route.sandbox().map(str::to_string));
    operation::set_workspace(route.workspace().map(str::to_string));
    // Drain sheds workload mutations, not the drain lifecycle itself: draining
    // again waits longer, stop ends the daemon, log level keeps it observable,
    // and cancel reaches work that is already running.
    if route.is_mutating()
        && services.draining.load(std::sync::atomic::Ordering::SeqCst)
        && !matches!(
            &route,
            routes::Route::CancelOperation(_)
                | routes::Route::Drain
                | routes::Route::DaemonStop
                | routes::Route::LogLevel
        )
    {
        return Processed::Buffered(failure(operation_id, draining_error()));
    }

    let target_label = match (route.sandbox(), route.workspace()) {
        (Some(sandbox), Some(workspace)) => format!("{sandbox}/{workspace}"),
        (Some(sandbox), None) => sandbox.to_string(),
        _ => route
            .detail_target(&body)
            .unwrap_or_else(|| "-".to_string()),
    };

    let async_requested = match request.query.get("async").map(String::as_str) {
        Some("true") | Some("1") => true,
        Some("false") | Some("0") | None => false,
        Some(other) => {
            return Processed::Buffered(failure(
                operation_id,
                ApiError::new(
                    ErrorCode::InvalidArgument,
                    format!("async must be true or false, found '{other}'"),
                ),
            ))
        }
    };
    if async_requested {
        return spawn::serve_async(
            &route,
            request,
            &body,
            &project,
            &operation_id,
            &target_label,
            peer_uid,
            config,
            services,
            shutdown,
        );
    }

    let active = route.is_mutating().then(|| {
        services.active_operations.begin(
            &operation_id,
            route.operation_kind(),
            &target_label,
            &crate::project::current(),
            peer_uid,
            route.is_stream(),
        )
    });
    let _cancellation = operation::CancellationScope::enter(
        active.as_ref().map(|guard| guard.cancellation_token()),
    );
    if route.is_mutating() {
        tracing::info!(
            operation_id = %operation_id,
            action = route.operation_kind(),
            sandbox = route.sandbox().unwrap_or(""),
            workspace = route.workspace().unwrap_or(""),
            "lifecycle operation started"
        );
    }

    if let Some(done) = raw::serve_raw(&route, request, config, services, stream, &operation_id) {
        return done;
    }

    if let Some(done) = upgrade::serve_stream(
        &route,
        request,
        &body,
        stream,
        config,
        services,
        &operation_id,
        peer_uid,
    ) {
        return done;
    }

    if route.is_mutating() {
        tracing::info!(
            operation_id = %operation_id,
            kind = route.operation_kind(),
            target = %target_label,
            "control API operation started"
        );
    }

    if let Some(done) = file::serve_file(&route, request, stream, config, &operation_id) {
        return done;
    }

    let metrics_started = Instant::now();
    let outcome = buffered::build_response(
        &route,
        request,
        &body,
        stream,
        config,
        services,
        shutdown,
        &operation_id,
        project,
        peer_uid,
    );

    publish_outcome(&route, &operation_id, &services.events, &outcome);
    telemetry::note_progress();
    if route.is_mutating() && !matches!(&outcome, Ok((_, _, replayed)) if *replayed) {
        telemetry::operation_finished(
            route.operation_kind(),
            outcome_result(&outcome),
            metrics_started.elapsed(),
        );
    }
    finish::audit_outcome(
        &route,
        request,
        services,
        &operation_id,
        &target_label,
        peer_uid,
        remote,
        &outcome,
    );

    finish::finish_response(
        &route,
        &body,
        config,
        services,
        stream,
        operation_id,
        outcome,
    )
}
