//! One-way framed streams for files, logs, and resource stats.

mod file;
mod file_upload;
mod logs;
mod network_log;
mod snapshot;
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

pub(super) fn file_upload(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace: &str,
) -> Result<(), ApiError> {
    file_upload::run(stream, request, config, operation_id, sandbox, workspace)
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

pub(super) fn network_log(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: Option<&str>,
    workspace: Option<&str>,
) -> Result<(), ApiError> {
    network_log::run(stream, request, config, operation_id, sandbox, workspace)
}

pub(super) fn snapshot_archive(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace: &str,
    snapshot: &str,
) -> Result<(), ApiError> {
    snapshot::download(
        stream,
        request,
        config,
        operation_id,
        sandbox,
        workspace,
        snapshot,
    )
}

pub(super) fn snapshot_import(
    request: &HttpRequest,
    config: &DaemonConfig,
    sandbox: &str,
    workspace: &str,
) -> Result<serde_json::Value, ApiError> {
    snapshot::upload(request, config, sandbox, workspace)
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
