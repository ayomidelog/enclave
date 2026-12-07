//! Raw JSONL export for the audit chain.

use std::io::Write;
use std::os::unix::net::UnixStream;

use anyhow::Context;
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::Value;

use crate::audit::NewEntry;
use crate::daemon::services::DaemonServices;
use crate::operation;

use super::routes::Route;

pub(super) fn export(
    stream: &mut UnixStream,
    request: &HttpRequest,
    services: &DaemonServices,
) -> Result<(), ApiError> {
    let since = request.query_u64("since");
    let action = request.query.get("action").map(String::as_str);
    let actor = match request.query.get("actor") {
        Some(raw) => Some(raw.parse::<u32>().map_err(|_| {
            ApiError::new(ErrorCode::InvalidArgument, "actor must be a 32-bit uid")
        })?),
        None => None,
    };
    let entries = services
        .audit
        .list(
            since,
            action,
            actor,
            request.query.get("operation_id").map(String::as_str),
            &crate::project::current(),
        )
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
    let mut body = Vec::new();
    for entry in entries {
        serde_json::to_writer(&mut body, &entry)
            .context("failed to serialize audit entry")
            .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?;
        body.push(b'\n');
    }
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .and_then(|_| stream.flush())
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

/// Audit details for a request: the operation's own, the operator's
/// `reason`/`approved_by` when the body carries them, plus the remote
/// peer attribution the TLS bridge stamped, when over TLS.
pub(super) fn audit_details(request: &HttpRequest, remote: bool) -> Option<Value> {
    let details = operation::take_audit_details();
    let body: Option<Value> = serde_json::from_slice(&request.body).ok();
    let reason = body
        .as_ref()
        .and_then(|body| body.get("reason"))
        .and_then(Value::as_str);
    let approved_by = body
        .as_ref()
        .and_then(|body| body.get("approved_by"))
        .cloned();
    if !remote && reason.is_none() && approved_by.is_none() {
        return details;
    }
    let mut object = details
        .and_then(|details| details.as_object().cloned())
        .unwrap_or_default();
    if let Some(reason) = reason {
        object.insert("reason".to_string(), Value::String(reason.to_string()));
    }
    if let Some(approved_by) = approved_by {
        object.insert("approved_by".to_string(), approved_by);
    }
    if remote {
        // The attribution headers are stamped by the TLS bridge; a local
        // caller that sets them is spoofing and must be ignored.
        if let Some(addr) = request.header("Enclave-Remote-Addr") {
            object.insert("remote_addr".to_string(), Value::String(addr.to_string()));
        }
        if let Some(subject) = request.header("Enclave-Remote-Subject") {
            object.insert(
                "remote_subject".to_string(),
                Value::String(subject.to_string()),
            );
        }
    }
    Some(Value::Object(object))
}

pub(super) fn audit_denial(
    services: &DaemonServices,
    peer_uid: u32,
    route: &Route,
    body: &Value,
    operation_id: &str,
    client: Option<&str>,
    code: ErrorCode,
) {
    let target = match (route.sandbox(), route.workspace()) {
        (Some(sandbox), Some(workspace)) => format!("{sandbox}/{workspace}"),
        (Some(sandbox), None) => sandbox.to_string(),
        _ => route.detail_target(body).unwrap_or_else(|| "-".to_string()),
    };
    if let Err(error) = services.audit.append(NewEntry {
        actor_uid: peer_uid,
        actor_gid: operation::peer().map(|(gid, _)| gid),
        client,
        connection: operation::connection(),
        action: route.policy_action(),
        target: &target,
        operation_id: Some(operation_id),
        result: "denied",
        error_code: Some(code.as_str()),
        details: None,
    }) {
        tracing::warn!("failed to append authorization-denial audit entry: {error:#}");
    }
}
