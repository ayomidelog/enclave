//! Raw JSONL export for the audit chain.

use std::io::Write;
use std::os::unix::net::UnixStream;

use anyhow::Context;
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};

use crate::daemon::services::DaemonServices;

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
