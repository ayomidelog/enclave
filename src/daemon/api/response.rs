use std::os::unix::net::UnixStream;

use anyhow::{Context, Result};
use enclave_protocol::http::{HttpRequest, HttpResponse, Method};
use enclave_protocol::{ApiError, Envelope, ErrorCode};
use serde_json::Value;

use crate::operation;

use super::routes::Route;

pub(super) fn publish_outcome(
    route: &Route,
    operation_id: &str,
    broker: &super::super::events::EventBroker,
    outcome: &Result<(u16, Value, bool), ApiError>,
) {
    let Ok((_, value, replayed)) = outcome else {
        return;
    };
    if *replayed {
        return;
    }
    let envelope = value.get("data");
    let previous = envelope
        .and_then(|data| data.get("previous_state"))
        .and_then(Value::as_str);
    let current = envelope
        .and_then(|data| data.get("current_state"))
        .and_then(Value::as_str);
    if let (Some(previous), Some(current)) = (previous, current) {
        if previous != current {
            super::super::events::state_changed(
                broker,
                route.sandbox(),
                route.workspace(),
                operation_id,
                previous,
                current,
            );
        }
    }
    let error = value
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str);
    super::super::events::operation_finished(
        broker,
        operation_id,
        route.operation_kind(),
        route.sandbox(),
        route.workspace(),
        error.is_none(),
        error,
    );
}

pub(super) fn parse_body(request: &HttpRequest) -> Result<Value, ApiError> {
    if request.method == Method::Put && request.path.ends_with("/files") {
        return Ok(Value::Null);
    }
    if request.method == Method::Post && request.path.ends_with("/snapshots/import-stream") {
        return Ok(Value::Null);
    }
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

pub(super) fn outcome_result(outcome: &Result<(u16, Value, bool), ApiError>) -> &'static str {
    match outcome {
        Ok((_, value, _)) => match value
            .get("error")
            .and_then(|error| error.get("code"))
            .and_then(Value::as_str)
        {
            None => "succeeded",
            Some("OPERATION_CANCELLED") => "cancelled",
            Some(_) => "failed",
        },
        Err(error) if error.code == ErrorCode::OperationCancelled => "cancelled",
        Err(_) => "failed",
    }
}

pub(super) fn operation_result(data: &Value) -> Value {
    const MAX_BYTES: usize = 64 * 1024;
    match serde_json::to_vec(data) {
        Ok(bytes) if bytes.len() <= MAX_BYTES => data.clone(),
        Ok(bytes) => serde_json::json!({ "truncated": true, "bytes": bytes.len() }),
        Err(_) => serde_json::json!({ "truncated": true }),
    }
}

pub(super) fn draining_error() -> ApiError {
    ApiError::new(
        ErrorCode::DaemonDraining,
        "daemon is draining; retry after it restarts",
    )
    .with_retry_after_ms(1000)
}

pub(super) fn failure(operation_id: String, error: ApiError) -> HttpResponse {
    let status = error.status();
    tracing::error!(
        error_code = error.code.as_str(),
        "request failed: {}",
        error.message.as_str()
    );
    match serde_json::to_vec(&Envelope::<Value>::failure(operation_id, error)) {
        Ok(body) => HttpResponse::json(status, body),
        Err(error) => HttpResponse::text(500, error.to_string()),
    }
}

pub(super) fn write_response(stream: &mut UnixStream, response: HttpResponse) -> Result<()> {
    response
        .write_to(stream)
        .context("failed to write control API response")
}

pub(super) struct ClearOperationOnDrop;

impl Drop for ClearOperationOnDrop {
    fn drop(&mut self) {
        operation::set_current(None);
        operation::set_actor(None);
        operation::set_sandbox(None);
        operation::set_workspace(None);
    }
}
