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

enum Processed {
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
        if !route.supports_async() {
            return Processed::Buffered(failure(
                operation_id,
                ApiError::new(
                    ErrorCode::InvalidArgument,
                    "async is only supported for mutating lifecycle routes",
                ),
            ));
        }
        let request_for_background = background::Request {
            route,
            http: request.clone(),
            body,
            project: project.clone(),
            operation_id: operation_id.clone(),
            target: target_label,
            peer_uid,
            peer: operation::peer(),
            connection: operation::connection(),
        };
        let spawn = || -> Result<(u16, Value), ApiError> {
            let operation = background::spawn(request_for_background, config, services, shutdown)?;
            let envelope = Envelope::success(operation_id.clone(), operation);
            let value = serde_json::to_value(&envelope).map_err(|error| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to serialize response envelope: {error}"),
                )
            })?;
            Ok((202, value))
        };
        let outcome = match request.header(enclave_protocol::version::IDEMPOTENCY_HEADER) {
            Some(key) => {
                let fingerprint = idempotency::fingerprint(
                    &project,
                    request.method.as_str(),
                    &request.path,
                    &request.body,
                );
                idempotency::execute(
                    &config.state_dir,
                    &idempotency::Request {
                        uid: peer_uid,
                        project: &project,
                        method: request.method.as_str(),
                        path: &request.path,
                        key,
                        fingerprint: &fingerprint,
                    },
                    spawn,
                )
                .map(|outcome| (outcome.status, outcome.body))
            }
            None => spawn(),
        };
        return match outcome {
            Ok((status, value)) => match serde_json::to_vec(&value) {
                Ok(body) => Processed::Buffered(HttpResponse::json(status, body)),
                Err(error) => Processed::Buffered(failure(
                    operation_id,
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to encode response envelope: {error}"),
                    ),
                )),
            },
            Err(error) => Processed::Buffered(failure(operation_id, error)),
        };
    }

    let active = route.is_mutating().then(|| {
        services.active_operations.begin(
            &operation_id,
            route.operation_kind(),
            &target_label,
            &crate::project::current(),
            peer_uid,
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

    if matches!(route, routes::Route::AuditExport) {
        return match audit::export(stream, request, services) {
            Ok(()) => Processed::Streamed,
            Err(error) => Processed::Buffered(failure(operation_id, error)),
        };
    }

    if matches!(route, routes::Route::NetworkReport)
        && request
            .query
            .get("format")
            .is_some_and(|format| format == "csv")
    {
        return match network::report_csv(&config.state_dir, &request.query) {
            Ok(body) => {
                use std::io::Write;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                match stream
                    .write_all(header.as_bytes())
                    .and_then(|_| stream.write_all(&body))
                    .and_then(|_| stream.flush())
                {
                    Ok(()) => Processed::Streamed,
                    Err(error) => Processed::Buffered(failure(
                        operation_id,
                        ApiError::new(ErrorCode::Internal, error.to_string()),
                    )),
                }
            }
            Err(error) => Processed::Buffered(failure(operation_id, error)),
        };
    }

    if matches!(route, routes::Route::Metrics) {
        return match metrics::scrape(config, services) {
            Ok(body) => Processed::Buffered(HttpResponse {
                status: 200,
                content_type: "text/plain; version=0.0.4; charset=utf-8",
                body,
                keep_alive: false,
            }),
            Err(error) => Processed::Buffered(failure(operation_id, error)),
        };
    }

    let streamed = match &route {
        routes::Route::FileStream(sandbox, workspace) => Some(framed::file(
            stream,
            request,
            config,
            &operation_id,
            sandbox,
            workspace,
        )),
        routes::Route::LogStream(sandbox, workspace) => Some(framed::logs(
            stream,
            request,
            config,
            &operation_id,
            sandbox,
            workspace,
        )),
        routes::Route::StatsStream(sandbox, workspace) => Some(framed::stats(
            stream,
            request,
            config,
            services,
            &operation_id,
            sandbox,
            workspace,
        )),
        routes::Route::SnapshotArchiveStream(sandbox, workspace, snapshot) => {
            Some(framed::snapshot_archive(
                stream,
                request,
                config,
                &operation_id,
                sandbox,
                workspace,
                snapshot,
            ))
        }
        routes::Route::WorkspaceNetworkLogStream(sandbox, workspace) => Some(framed::network_log(
            stream,
            request,
            config,
            &operation_id,
            Some(sandbox),
            Some(workspace),
        )),
        routes::Route::NetworkLogStream => Some(framed::network_log(
            stream,
            request,
            config,
            &operation_id,
            request.query.get("sandbox").map(String::as_str),
            request.query.get("workspace").map(String::as_str),
        )),
        _ => None,
    };
    if let Some(outcome) = streamed {
        return match outcome {
            Ok(()) => Processed::Streamed,
            Err(error) => Processed::Buffered(failure(operation_id, error)),
        };
    }

    if let routes::Route::ExecStream(sandbox, workspace) = &route {
        let stream_request = exec_stream::StreamRequest {
            config,
            services,
            sandbox,
            workspace,
            body: &body,
            operation_id: &operation_id,
            peer_uid,
            peer: operation::peer(),
            connection: operation::connection(),
            client: request.header(CLIENT_HEADER).map(str::to_string),
        };
        return match exec_stream::upgrade(stream, request, stream_request) {
            Ok(()) => Processed::Streamed,
            Err(error) => Processed::Buffered(failure(operation_id, error)),
        };
    }

    if matches!(route, routes::Route::Events) {
        if let Err(error) = stream::stream(stream, request, &services.events) {
            tracing::warn!("event stream ended: {error}");
        }
        return Processed::Streamed;
    }

    if route.is_mutating() {
        tracing::info!(
            operation_id = %operation_id,
            kind = route.operation_kind(),
            target = %target_label,
            "control API operation started"
        );
    }

    if request.method == Method::Get
        && matches!(
            route,
            routes::Route::WorkspaceAction(_, _, routes::WorkspaceAction::Files)
        )
    {
        let Some(sandbox) = route.sandbox() else {
            return Processed::Buffered(failure(
                operation_id,
                ApiError::new(ErrorCode::Internal, "file route without a sandbox"),
            ));
        };
        let Some(workspace) = route.workspace() else {
            return Processed::Buffered(failure(
                operation_id,
                ApiError::new(ErrorCode::Internal, "file route without a workspace"),
            ));
        };
        return match files::send_file(stream, request, sandbox, workspace, &config.state_dir) {
            Ok(()) => Processed::Streamed,
            Err(error) => Processed::Buffered(failure(operation_id, error)),
        };
    }

    let env = handlers::Env {
        config,
        shutdown,
        services,
        stream: Some(&*stream),
        peer_uid,
    };

    let build = || -> Result<(u16, Value), ApiError> {
        if route.is_mutating() {
            events::operation_started(
                &services.events,
                &operation_id,
                route.operation_kind(),
                route.sandbox(),
                route.workspace(),
            );
        }
        let phase_observer = route.is_mutating().then(|| {
            let broker = Arc::clone(&services.events);
            let operation_id = operation_id.clone();
            let kind = route.operation_kind();
            let sandbox = route.sandbox().map(str::to_string);
            let workspace = route.workspace().map(str::to_string);
            Rc::new(move |phase: &str| {
                events::operation_phase(
                    &broker,
                    &operation_id,
                    kind,
                    sandbox.as_deref(),
                    workspace.as_deref(),
                    phase,
                );
            }) as operation::PhaseObserver
        });
        let executed = operation::with_phase_observer(phase_observer, || {
            handlers::execute(&route, request, &body, &env)
        });
        let (envelope, result, error_code) = match executed {
            Ok(data) => {
                let result = operation_result(&data);
                (
                    Envelope::success(operation_id.clone(), data),
                    Some(result),
                    None,
                )
            }
            Err(error) => {
                let code = error.code.as_str().to_string();
                tracing::error!(
                    error_code = code.as_str(),
                    "request failed: {}",
                    error.message.as_str()
                );
                (
                    Envelope::failure(operation_id.clone(), error),
                    None,
                    Some(code),
                )
            }
        };
        if route.is_mutating() {
            let _ = crate::operation::record_outcome(
                &config.state_dir,
                &crate::project::current(),
                &operation_id,
                result,
                error_code.as_deref(),
            );
        }
        let status = envelope.error.as_ref().map(ApiError::status).unwrap_or(200);
        let value = serde_json::to_value(&envelope).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to serialize response envelope: {error}"),
            )
        })?;
        Ok((status, value))
    };

    let metrics_started = Instant::now();
    let outcome = match request.header(enclave_protocol::version::IDEMPOTENCY_HEADER) {
        Some(key) if route.is_mutating() => {
            let fingerprint = idempotency::fingerprint(
                &project,
                request.method.as_str(),
                &request.path,
                &request.body,
            );
            idempotency::execute(
                &config.state_dir,
                &idempotency::Request {
                    uid: peer_uid,
                    project: &project,
                    method: request.method.as_str(),
                    path: &request.path,
                    key,
                    fingerprint: &fingerprint,
                },
                build,
            )
            .map(|outcome| (outcome.status, outcome.body, outcome.replayed))
        }
        _ => build().map(|(status, value)| (status, value, false)),
    };

    publish_outcome(&route, &operation_id, &services.events, &outcome);
    telemetry::note_progress();
    if route.is_mutating() && !matches!(&outcome, Ok((_, _, replayed)) if *replayed) {
        telemetry::operation_finished(
            route.operation_kind(),
            outcome_result(&outcome),
            metrics_started.elapsed(),
        );
    }
    if route.is_mutating() {
        if let Ok((_, value, replayed)) = &outcome {
            if !replayed {
                let code = value
                    .get("error")
                    .and_then(|error| error.get("code"))
                    .and_then(Value::as_str);
                let result = if code.is_some() {
                    "failed"
                } else {
                    "succeeded"
                };
                if let Err(error) = services.audit.append(NewEntry {
                    actor_uid: peer_uid,
                    actor_gid: operation::peer().map(|(gid, _)| gid),
                    client: request.header(CLIENT_HEADER),
                    connection: operation::connection(),
                    action: route.operation_kind(),
                    target: &target_label,
                    operation_id: Some(&operation_id),
                    result,
                    error_code: code,
                    details: audit_details(request, remote),
                }) {
                    tracing::warn!("failed to append audit entry: {error:#}");
                }
            }
        }
    }

    let mut connection_bound = false;
    if matches!(route, routes::Route::AcquireLease)
        && body
            .get("bind")
            .or_else(|| body.get("connection_bound"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        if let Ok((_, value, replayed)) = &outcome {
            if !replayed {
                if let Some(lease_id) = value
                    .pointer("/data/lease_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                {
                    match stream.try_clone() {
                        Ok(monitor) => {
                            leases::spawn_connection_monitor(
                                config.clone(),
                                services.clone(),
                                lease_id,
                                monitor,
                            );
                            connection_bound = true;
                        }
                        Err(error) => {
                            tracing::warn!("failed to retain connection-bound lease: {error}");
                        }
                    }
                }
            }
        }
    }

    match outcome {
        Ok((status, value, _)) => match serde_json::to_vec(&value) {
            Ok(body) => {
                let response = HttpResponse::json(status, body);
                Processed::Buffered(if connection_bound {
                    response.keep_alive()
                } else {
                    response
                })
            }
            Err(error) => Processed::Buffered(failure(
                operation_id,
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to encode response envelope: {error}"),
                ),
            )),
        },
        Err(error) => Processed::Buffered(failure(operation_id, error)),
    }
}
