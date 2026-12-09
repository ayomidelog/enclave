//! Framed snapshot archive download with offset resume, plus chunked upload.
//!
//! Download (`GET .../snapshots/{name}/archive`) materializes the export
//! archive to a temp file and pumps it as frames; `?offset=` resumes a
//! partial transfer. Upload (`POST .../snapshots/import-stream`) accepts the
//! archive in ordered chunks identified by a client-chosen `session`; the
//! final chunk triggers the standard archive import.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::sync::{OnceLock, RwLock};

use enclave_protocol::frame::FrameType;
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::daemon::DaemonConfig;
use crate::workspace;

use super::{begin, send_error};
use crate::daemon::api::error::{self, Context, Target};

const CHUNK: usize = 64 * 1024;
const UPLOAD_SESSION_CAP: usize = 64 * 1024 * 1024;

#[derive(Debug, Default)]
struct UploadSessions {
    sessions: HashMap<String, UploadSession>,
}

#[derive(Debug)]
struct UploadSession {
    sandbox: String,
    workspace: String,
    received: u64,
    buffer: Vec<u8>,
    created: std::time::Instant,
}

/// Bound concurrent upload sessions and their lifetime: each session can
/// hold UPLOAD_SESSION_CAP bytes, so an uncapped map of abandoned
/// sessions grows daemon memory without bound.
const MAX_UPLOAD_SESSIONS: usize = 16;
const UPLOAD_SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

static UPLOAD_SESSIONS: OnceLock<RwLock<UploadSessions>> = OnceLock::new();

fn upload_sessions() -> &'static RwLock<UploadSessions> {
    UPLOAD_SESSIONS.get_or_init(|| RwLock::new(UploadSessions::default()))
}

pub(super) fn download(
    stream: &mut UnixStream,
    request: &HttpRequest,
    config: &DaemonConfig,
    operation_id: &str,
    sandbox: &str,
    workspace_name: &str,
    snapshot: &str,
) -> Result<(), ApiError> {
    let offset = request
        .query
        .get("offset")
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|_| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                "offset must be a non-negative integer",
            )
        })?
        .unwrap_or(0);
    let staging = workspace::temporary_workspace("snapshot-download");
    std::fs::create_dir_all(&staging).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to create staging dir: {error}"),
        )
    })?;
    // Every exit past this point removes the staging tree (metadata, open,
    // and seek failures previously leaked it).
    struct StagingGuard(std::path::PathBuf);
    impl Drop for StagingGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _staging_guard = StagingGuard(staging.clone());
    let archive_path = staging.join("archive.tar.zst");
    let export = workspace::export_workspace_snapshot_archive(
        &config.state_dir,
        sandbox,
        workspace_name,
        snapshot,
        &archive_path,
    );
    if let Err(error) = export {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(error::from_internal(
            &error,
            &Context {
                target: Target::Workspace,
                sandbox: Some(sandbox),
                workspace: Some(workspace_name),
                action: "workspace.snapshot.archive",
            },
        ));
    }
    let size = std::fs::metadata(&archive_path)
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))?
        .len();
    if offset > size {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            format!("offset {offset} is beyond archive size {size}"),
        ));
    }
    let mut file = File::open(&archive_path)
        .map_err(|error| ApiError::new(ErrorCode::Internal, error.to_string()))?;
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
        &json!({
            "stream": "snapshot-archive",
            "snapshot": snapshot,
            "offset": offset,
            "size": size,
        }),
    );
    let mut buffer = vec![0_u8; CHUNK];
    loop {
        if upgrade.cancelled() {
            break;
        }
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if writer
                    .send_data(&flow, FrameType::Stdout, &buffer[..read])
                    .is_err()
                {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                send_error(&writer, format!("archive read failed: {error}"));
                break;
            }
        }
    }
    upgrade.finish(stream);
    let _ = std::fs::remove_dir_all(&staging);
    Ok(())
}

pub(super) fn upload(
    request: &HttpRequest,
    config: &DaemonConfig,
    sandbox: &str,
    workspace_name: &str,
) -> Result<Value, ApiError> {
    let session = request.query.get("session").cloned().ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            "missing 'session' query parameter",
        )
    })?;
    let offset = request
        .query
        .get("offset")
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|_| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                "offset must be a non-negative integer",
            )
        })?
        .unwrap_or(0);
    let final_chunk = request
        .query
        .get("final")
        .is_some_and(|value| value == "true" || value == "1");
    let complete = push_chunk(
        session.clone(),
        sandbox,
        workspace_name,
        offset,
        &request.body,
    )?;
    if !final_chunk {
        return Ok(json!({ "session": session, "received": complete }));
    }
    let bytes = take_session(&session, sandbox, workspace_name)?;
    if bytes.is_empty() {
        abort_session(&session);
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "upload session is empty",
        ));
    }
    let staging = workspace::temporary_workspace("snapshot-upload");
    std::fs::create_dir_all(&staging).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to create staging dir: {error}"),
        )
    })?;
    let archive_path = staging.join("archive.tar.zst");
    if let Err(error) = std::fs::write(&archive_path, &bytes) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(ApiError::new(ErrorCode::Internal, error.to_string()));
    }
    let name = request.query.get("name").map(String::as_str);
    let replace = request
        .query
        .get("replace")
        .is_some_and(|value| value == "true" || value == "1");
    let outcome = workspace::import_workspace_snapshot_archive(
        &config.state_dir,
        sandbox,
        workspace_name,
        &archive_path,
        name,
        replace,
    );
    let _ = std::fs::remove_dir_all(&staging);
    match outcome {
        Ok(info) => Ok(json!({
            "session": session,
            "received": bytes.len(),
            "complete": true,
            "snapshot": info,
        })),
        Err(error) => Err(error::from_internal(
            &error,
            &Context {
                target: Target::Workspace,
                sandbox: Some(sandbox),
                workspace: Some(workspace_name),
                action: "workspace.snapshot.import",
            },
        )),
    }
}

fn push_chunk(
    session: String,
    sandbox: &str,
    workspace_name: &str,
    offset: u64,
    data: &[u8],
) -> Result<u64, ApiError> {
    let mut guard = upload_sessions()
        .write()
        .unwrap_or_else(|error| error.into_inner());
    // Sweep expired sessions opportunistically on every push.
    guard
        .sessions
        .retain(|_, entry| entry.created.elapsed() < UPLOAD_SESSION_TTL);
    if !guard.sessions.contains_key(session.as_str()) && guard.sessions.len() >= MAX_UPLOAD_SESSIONS
    {
        return Err(ApiError::new(
            ErrorCode::PayloadTooLarge,
            format!("too many concurrent upload sessions (max {MAX_UPLOAD_SESSIONS})"),
        ));
    }
    let entry = guard
        .sessions
        .entry(session)
        .or_insert_with(|| UploadSession {
            sandbox: sandbox.to_string(),
            workspace: workspace_name.to_string(),
            received: 0,
            buffer: Vec::new(),
            created: std::time::Instant::now(),
        });
    if entry.sandbox != sandbox || entry.workspace != workspace_name {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "upload session belongs to a different workspace",
        ));
    }
    if offset != entry.received {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            format!(
                "chunk offset {offset} does not match received {}",
                entry.received
            ),
        ));
    }
    if entry.buffer.len() + data.len() > UPLOAD_SESSION_CAP {
        return Err(ApiError::new(
            ErrorCode::PayloadTooLarge,
            format!("upload exceeds {UPLOAD_SESSION_CAP} byte cap"),
        ));
    }
    entry.received += data.len() as u64;
    entry.buffer.extend_from_slice(data);
    Ok(entry.received)
}

fn take_session(session: &str, sandbox: &str, workspace_name: &str) -> Result<Vec<u8>, ApiError> {
    let mut guard = upload_sessions()
        .write()
        .unwrap_or_else(|error| error.into_inner());
    match guard.sessions.remove(session) {
        Some(entry) if entry.sandbox == sandbox && entry.workspace == workspace_name => {
            Ok(entry.buffer)
        }
        _ => Err(ApiError::new(
            ErrorCode::OperationNotFound,
            format!("upload session '{session}' not found"),
        )),
    }
}

fn abort_session(session: &str) {
    if let Ok(mut guard) = upload_sessions().write() {
        guard.sessions.remove(session);
    }
}

#[cfg(test)]
#[path = "../../../../tests/src/daemon/api/framed/snapshot.rs"]
mod tests;
