//! One-way framed streams for files, logs, and resource stats.

mod file;
mod logs;
mod stats;

use std::os::unix::net::UnixStream;

use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::json;

use crate::daemon::DaemonConfig;

use super::frame_stream::{self, FrameWriter, Upgrade};

pub(super) fn file(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace: &str,
) -> Result<(), ApiError> {
    file::run(stream, request, config, operation_id, sandbox, workspace)
}

pub(super) fn logs(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace: &str,
) -> Result<(), ApiError> {
    logs::run(stream, request, config, operation_id, sandbox, workspace)
}

pub(super) fn stats(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    services: &crate::daemon::services::DaemonServices,
    operation_id: &str,
    sandbox: &str,
    workspace: &str,
) -> Result<(), ApiError> {
    stats::run(
        stream,
        request,
        config,
        services,
        operation_id,
        sandbox,
        workspace,
    )
}

pub(super) fn begin(stream: &mut UnixStream, operation_id: &str) -> Result<Upgrade, ApiError> {
    frame_stream::write_headers(stream, operation_id, None)
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))?;
    Upgrade::start(stream).map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))
}

pub(super) fn send_error(writer: &FrameWriter, error: impl std::fmt::Display) {
    let _ = writer.send_json(
        enclave_protocol::frame::FrameType::Error,
        &json!({ "code": "INTERNAL", "message": error.to_string() }),
    );
}
