use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use enclave_protocol::frame::{Frame, FrameType};
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::json;
use sha2::Digest;

use crate::daemon::DaemonConfig;
use crate::fsutil;

use super::super::frame_stream::{self, FlowControl, FrameWriter};
use super::send_error;

/// Streaming upload: the client sends a `Meta` frame
/// `{path, overwrite, size, mode?}`, then `Stdin` data frames, then an
/// `Exit` frame. Bytes land in a temp file beside the target and are
/// atomically renamed into place only when the byte count matches the
/// declared size; any drop or mismatch deletes the temp file. The reply
/// `Meta` frame carries `{path, bytes_written, sha256}`.
pub(super) fn run(
    stream: &mut UnixStream,
    _request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace: &str,
) -> Result<(), ApiError> {
    let internal = |error: String| ApiError::new(ErrorCode::Internal, error);
    frame_stream::write_headers(stream, operation_id, None)
        .map_err(|error| internal(error.to_string()))?;
    let writer = Arc::new(FrameWriter::new(
        stream
            .try_clone()
            .map_err(|error| internal(error.to_string()))?,
    ));
    let flow = Arc::new(FlowControl::new());
    let mut reader = stream
        .try_clone()
        .map_err(|error| internal(error.to_string()))?;

    let meta = match Frame::decode(&mut reader) {
        Ok(Some(frame)) if frame.frame_type == FrameType::Meta => frame.payload,
        _ => {
            send_error(&writer, "upload must begin with a metadata frame");
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                "upload must begin with a metadata frame",
            ));
        }
    };
    let meta: serde_json::Value = serde_json::from_slice(&meta).map_err(|error| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("upload metadata is not valid JSON: {error}"),
        )
    })?;
    let path = meta
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "upload metadata missing 'path'"))?
        .to_string();
    // Size is declared when the caller knows it (buffer/known-length
    // sources); streaming sources may omit it and are counted as they go.
    let size = meta.get("size").and_then(serde_json::Value::as_u64);
    let overwrite = meta
        .get("overwrite")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let declared_mode = meta
        .get("mode")
        .and_then(serde_json::Value::as_u64)
        .map(|mode| mode as u32 & 0o777);

    let (target, _workspace, _root, existing_mode) = super::super::files::upload_target(
        &config.state_dir,
        sandbox,
        workspace,
        &path,
        overwrite,
        size.unwrap_or(0),
    )?;
    let mode = declared_mode.unwrap_or(existing_mode);

    let temp = fsutil::temporary_path_for(&target);
    struct TempGuard(std::path::PathBuf, bool);
    impl Drop for TempGuard {
        fn drop(&mut self) {
            if !self.1 {
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }
    let mut guard = TempGuard(temp.clone(), false);
    let mut file = File::create(&temp).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to create upload temp file: {error}"),
        )
    })?;
    let mut hasher = sha2::Sha256::new();
    let mut written = 0u64;
    let fail = |writer: &Arc<FrameWriter>, message: String| -> ApiError {
        send_error(writer, &message);
        ApiError::new(ErrorCode::InvalidArgument, message)
    };
    loop {
        match Frame::decode(&mut reader) {
            Ok(Some(frame)) if frame.frame_type == FrameType::Stdin => {
                hasher.update(&frame.payload);
                written += frame.payload.len() as u64;
                if size.is_some_and(|declared| written > declared) {
                    return Err(fail(
                        &writer,
                        format!("upload exceeds declared size {}", size.unwrap_or_default()),
                    ));
                }
                if let Err(error) = file.write_all(&frame.payload) {
                    return Err(fail(
                        &writer,
                        format!("failed to write upload data: {error}"),
                    ));
                }
            }
            Ok(Some(frame)) if frame.frame_type == FrameType::Exit => break,
            Ok(Some(_)) => continue,
            Ok(None) => {
                return Err(fail(
                    &writer,
                    "upload stream ended before the completion frame".to_string(),
                ));
            }
            Err(error) => {
                return Err(fail(
                    &writer,
                    format!("upload frame decode failed: {error}"),
                ));
            }
        }
    }
    if size.is_some_and(|declared| written != declared) {
        return Err(fail(
            &writer,
            format!(
                "upload size mismatch: declared {}, received {written}",
                size.unwrap_or_default()
            ),
        ));
    }
    file.sync_all()
        .map_err(|error| fail(&writer, format!("failed to sync upload: {error}")))?;
    drop(file);
    fs::set_permissions(&temp, fs::Permissions::from_mode(mode))
        .map_err(|error| fail(&writer, format!("failed to set mode on upload: {error}")))?;
    fs::rename(&temp, &target)
        .map_err(|error| fail(&writer, format!("failed to publish upload: {error}")))?;
    guard.1 = true;
    let summary = json!({
        "path": path,
        "bytes_written": written,
        "sha256": format!("{:x}", hasher.finalize()),
    });
    writer
        .send_json(FrameType::Meta, &summary)
        .map_err(|error| internal(error.to_string()))?;
    let _ = flow;
    Ok(())
}
