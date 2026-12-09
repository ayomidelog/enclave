use std::fs::File;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use enclave_protocol::frame::FrameType;
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::json;

use crate::daemon::DaemonConfig;

use super::{begin, send_error};

const CHUNK: usize = 64 * 1024;
const FOLLOW_POLL: Duration = Duration::from_millis(100);

pub(super) fn run(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace: &str,
) -> Result<(), ApiError> {
    let path = request.query.get("path").cloned().ok_or_else(|| {
        ApiError::new(ErrorCode::InvalidArgument, "missing 'path' query parameter")
    })?;
    let target = super::super::files::stream_target(&config.state_dir, sandbox, workspace, &path)?;
    let metadata = std::fs::metadata(&target)
        .map_err(|error| ApiError::new(ErrorCode::PathNotFound, format!("{path}: {error}")))?;
    if !metadata.is_file() {
        return Err(ApiError::new(
            ErrorCode::PathNotAllowed,
            format!("{path} is not a regular file"),
        ));
    }
    let (workspace_metadata, secrets) =
        crate::workspace::stream_secrets(&config.state_dir, sandbox, workspace).map_err(
            |error| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to resolve workspace credentials: {error:#}"),
                )
            },
        )?;
    let follow = request
        .query
        .get("follow")
        .is_some_and(|value| value == "true");
    // A malformed offset is a client error, not silently "from the
    // start" (the snapshot download sibling rejects it the same way).
    let offset = match request.query.get("offset") {
        None => 0,
        Some(value) => value.parse::<u64>().map_err(|_| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("offset must be a non-negative integer, got '{value}'"),
            )
        })?,
    };
    // Optional length cap: ranged reads of one file without holding the
    // whole follow loop open for the rest of the file.
    let length = match request.query.get("length") {
        None => None,
        Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("length must be a non-negative integer, got '{raw}'"),
            )
        })?),
    };
    let mut file = File::open(&target)
        .map_err(|error| ApiError::new(ErrorCode::PathNotFound, format!("{path}: {error}")))?;
    if offset > 0 {
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(offset))
            .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))?;
    }

    let upgrade = begin(stream, operation_id)?;
    let writer = upgrade.writer();
    let flow = upgrade.flow();
    let _ = writer.send_json(
        FrameType::Meta,
        &json!({ "stream": "file", "path": path, "offset": offset, "follow": follow }),
    );
    let mut scrubber =
        crate::workspace::RotatingScrubber::new(&config.state_dir, workspace_metadata, &secrets);
    let mut buffer = vec![0_u8; CHUNK];
    let mut complete = false;
    let mut remaining = length;
    loop {
        if upgrade.cancelled() {
            break;
        }
        if remaining == Some(0) {
            complete = true;
            break;
        }
        let want = match remaining {
            Some(left) => buffer.len().min(left as usize),
            None => buffer.len(),
        };
        match file.read(&mut buffer[..want]) {
            Ok(0) if follow => upgrade.sleep(FOLLOW_POLL),
            Ok(0) => {
                complete = true;
                break;
            }
            Ok(read) => {
                if let Some(left) = remaining.as_mut() {
                    *left = left.saturating_sub(read as u64);
                }
                let clean = scrubber.push(&buffer[..read]);
                if !clean.is_empty() && writer.send_data(&flow, FrameType::Stdout, &clean).is_err()
                {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                send_error(&writer, format!("file read failed: {error}"));
                break;
            }
        }
    }
    if complete {
        let tail = scrubber.finish();
        if !tail.is_empty() {
            let _ = writer.send_data(&flow, FrameType::Stdout, &tail);
        }
    }
    upgrade.finish(stream);
    Ok(())
}
