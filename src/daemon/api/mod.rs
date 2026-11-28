mod ensure;
mod error;
mod handlers;
mod idempotency;
mod operations;
mod routes;

use std::io::{BufReader, Cursor, Read};
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use anyhow::{Context, Result};
use enclave_protocol::http::{HttpRequest, HttpResponse};
use enclave_protocol::version::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_HEADER_BYTES, PROTOCOL_HEADER, PROTOCOL_VERSION,
};
use enclave_protocol::{ApiError, Envelope, ErrorCode};
use serde_json::Value;

use crate::operation;

use super::services::DaemonServices;
use super::DaemonConfig;

pub(super) fn handle_http(
    stream: &mut UnixStream,
    first_line: String,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &DaemonServices,
) -> Result<()> {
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

    let response = process(&request, config, shutdown, services, stream);
    write_response(stream, response)
}

fn process(
    request: &HttpRequest,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &DaemonServices,
    stream: &UnixStream,
) -> HttpResponse {
    let operation_id = operation::new_id();
    operation::set_current(Some(operation_id.clone()));
    let _clear = ClearOperationOnDrop;

    if let Some(version) = request.header(PROTOCOL_HEADER) {
        if version.trim() != PROTOCOL_VERSION.to_string() {
            return failure(
                operation_id,
                ApiError::new(
                    ErrorCode::UnsupportedSchemaVersion,
                    format!("unsupported protocol version {version}; this daemon serves v1"),
                ),
            );
        }
    }

    let body = match parse_body(request) {
        Ok(body) => body,
        Err(error) => return failure(operation_id, error),
    };

    let route = match routes::Route::parse(request.method, &request.path) {
        Ok(route) => route,
        Err(error) => return failure(operation_id, error),
    };

    let peer_uid = match super::request::peer_uid(stream) {
        Ok(uid) => uid,
        Err(error) => {
            return failure(
                operation_id,
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to resolve caller identity: {error:#}"),
                ),
            )
        }
    };
    if !services.rate_limiter.allow(peer_uid) {
        return failure(
            operation_id,
            ApiError::new(
                ErrorCode::RateLimited,
                format!("request rate exceeded for uid {peer_uid}"),
            )
            .with_retry_after_ms(1_000),
        );
    }
    if let Err(error) = crate::policy::authorize(&config.state_dir, peer_uid, route.policy_action())
    {
        return failure(
            operation_id,
            ApiError::new(ErrorCode::PolicyDenied, error.to_string()).with_details(
                serde_json::json!({ "action": route.policy_action(), "uid": peer_uid }),
            ),
        );
    }

    let target_label = match (route.sandbox(), route.workspace()) {
        (Some(sandbox), Some(workspace)) => format!("{sandbox}/{workspace}"),
        (Some(sandbox), None) => sandbox.to_string(),
        _ => "-".to_string(),
    };
    let _active = route.is_mutating().then(|| {
        services
            .active_operations
            .begin(&operation_id, route.operation_kind(), &target_label)
    });
    if route.is_mutating() {
        tracing::info!(
            operation_id = %operation_id,
            kind = route.operation_kind(),
            target = %target_label,
            "control API operation started"
        );
    }

    let env = handlers::Env {
        config,
        shutdown,
        services,
        stream,
    };

    let build = || -> Result<(u16, Value), ApiError> {
        let envelope = match handlers::execute(&route, request, &body, &env) {
            Ok(data) => Envelope::success(operation_id.clone(), data),
            Err(error) => Envelope::failure(operation_id.clone(), error),
        };
        let status = envelope.error.as_ref().map(ApiError::status).unwrap_or(200);
        let value = serde_json::to_value(&envelope).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to serialize response envelope: {error}"),
            )
        })?;
        Ok((status, value))
    };

    let outcome = match request.header(enclave_protocol::version::IDEMPOTENCY_HEADER) {
        Some(key) if route.is_mutating() => {
            let fingerprint =
                idempotency::fingerprint(request.method.as_str(), &request.path, &request.body);
            idempotency::execute(
                &config.state_dir,
                peer_uid,
                request.method.as_str(),
                &request.path,
                key,
                &fingerprint,
                build,
            )
            .map(|outcome| (outcome.status, outcome.body))
        }
        _ => build(),
    };

    match outcome {
        Ok((status, value)) => match serde_json::to_vec(&value) {
            Ok(body) => HttpResponse::json(status, body),
            Err(error) => failure(
                operation_id,
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to encode response envelope: {error}"),
                ),
            ),
        },
        Err(error) => failure(operation_id, error),
    }
}

fn parse_body(request: &HttpRequest) -> Result<Value, ApiError> {
    if request.body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&request.body).map_err(|error| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("request body is not valid JSON: {error}"),
        )
    })
}

fn failure(operation_id: String, error: ApiError) -> HttpResponse {
    let status = error.status();
    match serde_json::to_vec(&Envelope::<Value>::failure(operation_id, error)) {
        Ok(body) => HttpResponse::json(status, body),
        Err(error) => HttpResponse::text(500, error.to_string()),
    }
}

fn write_response(stream: &mut UnixStream, response: HttpResponse) -> Result<()> {
    response
        .write_to(stream)
        .context("failed to write control API response")
}

struct ClearOperationOnDrop;

impl Drop for ClearOperationOnDrop {
    fn drop(&mut self) {
        operation::set_current(None);
    }
}
