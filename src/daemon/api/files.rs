use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{SecondsFormat, TimeZone, Utc};
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::daemon::events;
use crate::fsutil;
use crate::hostcmd::HostCommand;
use crate::operation;
use crate::workspace;

use super::handlers::Env;

pub(super) fn write_file(
    request: &HttpRequest,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let path = required_path(request)?;
    if let Some(limit) = parse_max_bytes(request)? {
        if request.body.len() as u64 > limit {
            return Err(ApiError::new(
                ErrorCode::PayloadTooLarge,
                format!("request body exceeds max_bytes {limit}"),
            )
            .with_details(json!({
                "path": path,
                "max_bytes": limit,
                "body_bytes": request.body.len(),
            })));
        }
    }
    let metadata = workspace::workspace_metadata(&env.config.state_dir, sandbox, workspace)
        .map_err(|error| {
            ApiError::new(
                ErrorCode::WorkspaceNotFound,
                format!("workspace {workspace} in sandbox {sandbox} was not found: {error:#}"),
            )
        })?;
    let root = workspace_root_for(&metadata);
    let target = resolve(&root, &path)?;
    // Strict like other query booleans: anything but true/1/false/0 is a
    // client error, not silently "overwrite" (the old != "false" rule
    // treated garbage as true).
    let overwrite = match request.query.get("overwrite") {
        None => true,
        Some(value) if matches!(value.as_str(), "true" | "1") => true,
        Some(value) if matches!(value.as_str(), "false" | "0") => false,
        Some(value) => {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                format!("overwrite must be true or false, got '{value}'"),
            ));
        }
    };
    if target.exists() {
        let metadata = fs::symlink_metadata(&target).map_err(|error| io_error(&path, error))?;
        if metadata.is_dir() {
            return Err(ApiError::new(
                ErrorCode::PathNotAllowed,
                format!("{path} is a directory"),
            ));
        }
        if !overwrite {
            return Err(
                ApiError::new(ErrorCode::PathExists, format!("{path} already exists"))
                    .with_details(json!({ "path": path })),
            );
        }
    }
    if let Some(parent) = target.parent() {
        if !parent.is_dir() {
            return Err(ApiError::new(
                ErrorCode::PathNotFound,
                format!("parent directory of {path} does not exist"),
            )
            .with_details(json!({ "path": path })));
        }
    }
    let existing_bytes = target
        .metadata()
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let growth = (request.body.len() as u64).saturating_sub(existing_bytes);
    ensure_disk_space(&metadata, &root, &path, growth, env, sandbox, workspace)?;
    let mode = target
        .metadata()
        .map(|metadata| metadata.permissions().mode() & 0o777)
        .unwrap_or(0o644);
    fsutil::write_file_atomic(&target, &request.body, mode).map_err(|error| {
        let api = write_error(&path, error);
        if api.code == ErrorCode::DiskQuotaExceeded {
            publish_disk_limit(env, sandbox, workspace, &path, None, None);
        }
        api
    })?;
    Ok(json!({ "path": path, "bytes_written": request.body.len() }))
}

fn parse_max_bytes(request: &HttpRequest) -> Result<Option<u64>, ApiError> {
    let Some(raw) = request.query.get("max_bytes") else {
        return Ok(None);
    };
    raw.parse::<u64>().map(Some).map_err(|_| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            "max_bytes must be a non-negative integer",
        )
        .with_details(json!({ "max_bytes": raw }))
    })
}

fn ensure_disk_space(
    metadata: &workspace::WorkspaceMetadata,
    root: &Path,
    path: &str,
    growth: u64,
    env: &Env<'_>,
    sandbox: &str,
    workspace: &str,
) -> Result<(), ApiError> {
    if growth == 0
        || metadata.limits.disk_bytes.is_none()
        || metadata.home_mount_source_path.is_some()
        || !fsutil::is_mountpoint(root).unwrap_or(false)
    {
        return Ok(());
    }
    let remaining = fsutil::free_bytes(root).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to read free space for {path}: {error:#}"),
        )
    })?;
    if growth > remaining {
        publish_disk_limit(env, sandbox, workspace, path, Some(growth), Some(remaining));
        return Err(ApiError::new(
            ErrorCode::DiskQuotaExceeded,
            format!("writing {path} needs {growth} bytes but only {remaining} remain"),
        )
        .with_details(json!({
            "path": path,
            "requested_bytes": growth,
            "remaining_bytes": remaining,
        })));
    }
    Ok(())
}

fn publish_disk_limit(
    env: &Env<'_>,
    sandbox: &str,
    workspace: &str,
    path: &str,
    requested: Option<u64>,
    remaining: Option<u64>,
) {
    events::resource_limit_hit(
        &env.services.events,
        Some(sandbox),
        Some(workspace),
        operation::current().as_deref(),
        json!({
            "resource": "disk",
            "reason": "quota",
            "path": path,
            "requested_bytes": requested,
            "remaining_bytes": remaining,
        }),
    );
}

fn write_error(path: &str, error: anyhow::Error) -> ApiError {
    if error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|error| error.raw_os_error() == Some(libc::ENOSPC))
    {
        return ApiError::new(
            ErrorCode::DiskQuotaExceeded,
            format!("writing {path} exhausted the workspace disk quota"),
        )
        .with_details(json!({ "path": path }));
    }
    ApiError::new(
        ErrorCode::Internal,
        format!("failed to write {path}: {error:#}"),
    )
}

pub(super) fn list(
    request: &HttpRequest,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let path = required_path(request)?;
    let root = workspace_root(&env.config.state_dir, sandbox, workspace)?;
    let target = resolve(&root, &path)?;
    let metadata = fs::metadata(&target).map_err(|error| io_error(&path, error))?;
    if !metadata.is_dir() {
        return Err(ApiError::new(
            ErrorCode::NotADirectory,
            format!("{path} is not a directory"),
        ));
    }
    let recursive = request
        .query
        .get("recursive")
        .is_some_and(|value| value == "true");
    let mut entries = Vec::new();
    collect_entries(&target, &path, recursive, &mut entries)
        .map_err(|error| io_error(&path, error))?;
    Ok(Value::Array(entries))
}

pub(super) fn stream_target(
    state_dir: &Path,
    sandbox: &str,
    workspace: &str,
    path: &str,
) -> Result<PathBuf, ApiError> {
    let root = workspace_root(state_dir, sandbox, workspace)?;
    resolve(&root, path)
}

pub(super) fn send_file(
    stream: &mut UnixStream,
    request: &HttpRequest,
    sandbox: &str,
    workspace: &str,
    state_dir: &Path,
) -> Result<(), ApiError> {
    let path = required_path(request)?;
    let root = workspace_root(state_dir, sandbox, workspace)?;
    let target = resolve(&root, &path)?;
    let metadata = fs::metadata(&target).map_err(|error| io_error(&path, error))?;
    if metadata.is_dir() {
        let archive = request.query.get("archive").map(String::as_str);
        let (gzip, content_type) = match archive {
            Some("tar") => (false, "application/x-tar"),
            Some("tar.gz" | "tgz") => (true, "application/gzip"),
            _ => {
                return Err(ApiError::new(
                    ErrorCode::PathNotAllowed,
                    format!("{path} is a directory; request ?archive=tar or ?archive=tar.gz"),
                )
                .with_details(json!({ "path": path })));
            }
        };
        let archive_path = fsutil::temporary_path_for(&state_dir.join("file-archive"));
        let result = create_directory_archive(&target, &root, &archive_path, gzip);
        if let Err(error) = result {
            let _ = fs::remove_file(&archive_path);
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("failed to archive {path}: {error:#}"),
            ));
        }
        let sent = send_path(stream, &archive_path, content_type, &path);
        let _ = fs::remove_file(&archive_path);
        return sent;
    }
    send_path(stream, &target, "application/octet-stream", &path)
}

fn create_directory_archive(
    target: &Path,
    root: &Path,
    archive: &Path,
    gzip: bool,
) -> anyhow::Result<()> {
    let (parent, name) = if target == root {
        (target, OsStr::new("."))
    } else {
        (
            target
                .parent()
                .ok_or_else(|| anyhow::anyhow!("directory has no parent"))?,
            target
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("directory has no name"))?,
        )
    };
    let mut command = HostCommand::new("tar").arg("-C").arg(parent);
    command = if gzip {
        command.arg("-czf")
    } else {
        command.arg("-cf")
    };
    command
        .arg(archive)
        .arg(name)
        .timeout(Duration::from_secs(600))
        .run_checked()?;
    Ok(())
}

fn send_path(
    stream: &mut UnixStream,
    target: &Path,
    content_type: &str,
    label: &str,
) -> Result<(), ApiError> {
    let metadata = fs::metadata(target).map_err(|error| io_error(label, error))?;
    let mut file = File::open(target).map_err(|error| io_error(label, error))?;
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        metadata.len()
    );
    if let Err(error) = stream.write_all(header.as_bytes()) {
        return Err(io_error(label, error));
    }
    // Headers are on the wire: a later failure cannot be reported as a
    // buffered error envelope (that would append a second response to
    // the same stream). Log, close, and report the stream as done.
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if let Err(error) = stream.write_all(&buffer[..read]) {
                    tracing::warn!("failed streaming {label}: {error}");
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    return Ok(());
                }
            }
            Err(error) => {
                tracing::warn!("failed reading {label} while streaming: {error}");
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return Ok(());
            }
        }
    }
    let _ = stream.flush();
    Ok(())
}

fn workspace_root(state_dir: &Path, sandbox: &str, workspace: &str) -> Result<PathBuf, ApiError> {
    let metadata =
        workspace::workspace_metadata(state_dir, sandbox, workspace).map_err(|error| {
            ApiError::new(
                ErrorCode::WorkspaceNotFound,
                format!("workspace {workspace} in sandbox {sandbox} was not found: {error:#}"),
            )
        })?;
    Ok(workspace_root_for(&metadata))
}

fn workspace_root_for(metadata: &workspace::WorkspaceMetadata) -> PathBuf {
    metadata
        .home_mount_source_path
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(&metadata.filesystem_path))
}

fn required_path(request: &HttpRequest) -> Result<String, ApiError> {
    request
        .query
        .get("path")
        .cloned()
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'path' query parameter"))
}

fn resolve(root: &Path, path: &str) -> Result<PathBuf, ApiError> {
    if !path.starts_with('/') {
        return Err(
            ApiError::new(ErrorCode::InvalidArgument, "file path must be absolute")
                .with_details(json!({ "path": path })),
        );
    }
    let relative = if path == "/home" {
        ""
    } else {
        path.strip_prefix("/home/").ok_or_else(|| {
            ApiError::new(
                ErrorCode::PathNotAllowed,
                "the file API exposes /home inside a workspace",
            )
            .with_details(json!({ "path": path }))
        })?
    };
    let candidate = root.join(relative);
    fsutil::ensure_path_within(root, &candidate, "workspace path").map_err(|error| {
        ApiError::new(
            ErrorCode::PathNotAllowed,
            format!("path {path} is outside the workspace: {error:#}"),
        )
        .with_details(json!({ "path": path }))
    })
}

fn io_error(path: &str, error: std::io::Error) -> ApiError {
    let code = match error.kind() {
        std::io::ErrorKind::NotFound => ErrorCode::PathNotFound,
        std::io::ErrorKind::PermissionDenied => ErrorCode::PathNotAllowed,
        std::io::ErrorKind::AlreadyExists => ErrorCode::PathExists,
        _ => ErrorCode::Internal,
    };
    ApiError::new(code, format!("{path}: {error}")).with_details(json!({ "path": path }))
}

fn collect_entries(
    directory: &Path,
    display: &str,
    recursive: bool,
    entries: &mut Vec<Value>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let relative = format!("{}/{}", display.trim_end_matches('/'), name);
        let metadata = fs::symlink_metadata(&path)?;
        let kind = if metadata.file_type().is_symlink() {
            enclave_protocol::FileKind::Symlink
        } else if metadata.is_dir() {
            enclave_protocol::FileKind::Directory
        } else if metadata.is_file() {
            enclave_protocol::FileKind::File
        } else {
            enclave_protocol::FileKind::Other
        };
        entries.push(
            serde_json::to_value(enclave_protocol::FileEntry {
                name,
                path: relative.clone(),
                kind,
                size: metadata.len(),
                mode: metadata.permissions().mode() & 0o7777,
                mtime: Utc
                    .timestamp_opt(metadata.mtime(), 0)
                    .single()
                    .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true)),
            })
            .map_err(|error| std::io::Error::other(error.to_string()))?,
        );
        if recursive && metadata.is_dir() {
            collect_entries(&path, &relative, true, entries)?;
        }
    }
    Ok(())
}
