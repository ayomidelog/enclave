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

/// `Some((growth, remaining))` when writing `growth` more bytes would
/// exceed the workspace disk budget. Shared by the buffered write path
/// and the framed upload handler (which has no Env to publish through).
pub(super) fn disk_space_shortfall(
    metadata: &workspace::WorkspaceMetadata,
    root: &Path,
    path: &str,
    growth: u64,
) -> Result<Option<(u64, u64)>, ApiError> {
    if growth == 0
        || metadata.limits.disk_bytes.is_none()
        || metadata.home_mount_source_path.is_some()
        || !fsutil::is_mountpoint(root).unwrap_or(false)
    {
        return Ok(None);
    }
    let remaining = fsutil::free_bytes(root).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to read free space for {path}: {error:#}"),
        )
    })?;
    Ok((growth > remaining).then_some((growth, remaining)))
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
    if let Some((growth, remaining)) = disk_space_shortfall(metadata, root, path, growth)? {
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
    let offset = parse_range_query(request, "offset")?.unwrap_or(0);
    let length = parse_range_query(request, "length")?;
    send_path_slice(
        stream,
        &target,
        "application/octet-stream",
        &path,
        offset,
        length,
    )
}

fn parse_range_query(request: &HttpRequest, key: &str) -> Result<Option<u64>, ApiError> {
    match request.query.get(key) {
        None => Ok(None),
        Some(raw) => raw.parse::<u64>().map(Some).map_err(|_| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("{key} must be a non-negative integer"),
            )
            .with_details(json!({ "path": key, key: raw }))
        }),
    }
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
    send_path_slice(stream, target, content_type, label, 0, None)
}

fn send_path_slice(
    stream: &mut UnixStream,
    target: &Path,
    content_type: &str,
    label: &str,
    offset: u64,
    length: Option<u64>,
) -> Result<(), ApiError> {
    let metadata = fs::metadata(target).map_err(|error| io_error(label, error))?;
    let mut file = File::open(target).map_err(|error| io_error(label, error))?;
    let start = offset.min(metadata.len());
    let count = length
        .map(|len| len.min(metadata.len() - start))
        .unwrap_or(metadata.len() - start);
    if start > 0 {
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(start))
            .map_err(|error| io_error(label, error))?;
    }
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {count}\r\nConnection: close\r\n\r\n",
    );
    if let Err(error) = stream.write_all(header.as_bytes()) {
        return Err(io_error(label, error));
    }
    // Headers are on the wire: a later failure cannot be reported as a
    // buffered error envelope (that would append a second response to
    // the same stream). Log, close, and report the stream as done.
    let mut buffer = [0_u8; 64 * 1024];
    let mut remaining = count;
    loop {
        if remaining == 0 {
            break;
        }
        let want = buffer.len().min(remaining as usize);
        match file.read(&mut buffer[..want]) {
            Ok(0) => break,
            Ok(read) => {
                remaining -= read as u64;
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

/// Resolve a to-be-created path: lexically clean `..`/`.` first, then
/// canonicalize the nearest existing ancestor and require it inside the
/// root, then append the not-yet-existing suffix. Same /home confinement
/// as `resolve`, for paths whose parents are about to be created.
fn resolve_for_create(root: &Path, path: &str) -> Result<PathBuf, ApiError> {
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
    let mut cleaned = PathBuf::new();
    for component in Path::new(relative).components() {
        match component {
            std::path::Component::Normal(part) => cleaned.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !cleaned.pop() {
                    break;
                }
            }
            _ => {}
        }
    }
    let candidate = root.join(&cleaned);
    let mut existing = candidate.clone();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                suffix.push(name.to_os_string());
                existing.pop();
            }
            None => break,
        }
    }
    let canonical_existing = existing
        .canonicalize()
        .map_err(|error| io_error(path, error))?;
    let canonical_root = root.canonicalize().map_err(|error| io_error(path, error))?;
    if !canonical_existing.starts_with(&canonical_root) {
        return Err(ApiError::new(
            ErrorCode::PathNotAllowed,
            format!("path {path} is outside the workspace"),
        )
        .with_details(json!({ "path": path })));
    }
    let mut out = canonical_existing;
    for part in suffix.iter().rev() {
        out.push(part);
    }
    Ok(out)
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

fn entry_json(display: &str, metadata: &fs::Metadata) -> Value {
    let kind = if metadata.file_type().is_symlink() {
        enclave_protocol::FileKind::Symlink
    } else if metadata.is_dir() {
        enclave_protocol::FileKind::Directory
    } else if metadata.is_file() {
        enclave_protocol::FileKind::File
    } else {
        enclave_protocol::FileKind::Other
    };
    let name = Path::new(display)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| display.to_string());
    serde_json::to_value(enclave_protocol::FileEntry {
        name,
        path: display.to_string(),
        kind,
        size: metadata.len(),
        mode: metadata.permissions().mode() & 0o7777,
        mtime: Utc
            .timestamp_opt(metadata.mtime(), 0)
            .single()
            .map(|time| time.to_rfc3339_opts(SecondsFormat::Millis, true)),
    })
    .unwrap_or(Value::Null)
}

fn query_bool(request: &HttpRequest, key: &str) -> Result<bool, ApiError> {
    match request.query.get(key) {
        None => Ok(false),
        Some(value) if matches!(value.as_str(), "true" | "1") => Ok(true),
        Some(value) if matches!(value.as_str(), "false" | "0") => Ok(false),
        Some(value) => Err(ApiError::new(
            ErrorCode::InvalidArgument,
            format!("{key} must be true or false, got '{value}'"),
        )),
    }
}

fn body_path(body: &Value, key: &str) -> Result<String, ApiError> {
    body.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, format!("missing '{key}'")))
}

fn body_bool(body: &Value, key: &str, default: bool) -> bool {
    body.get(key).and_then(Value::as_bool).unwrap_or(default)
}

/// `GET files/stat?path=` — one entry of the same shape `ls` returns,
/// without listing the parent.
/// Pre-write checks shared by the buffered write and the framed upload:
/// resolve the target, refuse directories, honour overwrite, require the
/// parent directory, and check disk space for `declared_size` growth.
/// Returns (target, workspace metadata, root, existing mode or 0o644).
pub(super) fn upload_target(
    state_dir: &Path,
    sandbox: &str,
    workspace: &str,
    path: &str,
    overwrite: bool,
    declared_size: u64,
) -> Result<(PathBuf, workspace::WorkspaceMetadata, PathBuf, u32), ApiError> {
    let metadata =
        workspace::workspace_metadata(state_dir, sandbox, workspace).map_err(|error| {
            ApiError::new(
                ErrorCode::WorkspaceNotFound,
                format!("workspace {workspace} in sandbox {sandbox} was not found: {error:#}"),
            )
        })?;
    let root = workspace_root_for(&metadata);
    let target = resolve(&root, path)?;
    let mut mode = 0o644u32;
    if target.exists() {
        let existing = fs::symlink_metadata(&target).map_err(|error| io_error(path, error))?;
        if existing.is_dir() {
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
        mode = existing.permissions().mode() & 0o777;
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
    let existing_bytes = target.metadata().map(|m| m.len()).unwrap_or(0);
    let growth = declared_size.saturating_sub(existing_bytes);
    if let Some((growth, remaining)) = disk_space_shortfall(&metadata, &root, path, growth)? {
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
    Ok((target, metadata, root, mode))
}

/// Resolve the extraction directory for a framed archive upload: the
/// workspace-confined directory the archive's entries land in, created
/// when missing. The target must be a directory (or absent), never a file.
pub(super) fn archive_target(
    state_dir: &Path,
    sandbox: &str,
    workspace: &str,
    path: &str,
) -> Result<PathBuf, ApiError> {
    let metadata =
        workspace::workspace_metadata(state_dir, sandbox, workspace).map_err(|error| {
            ApiError::new(
                ErrorCode::WorkspaceNotFound,
                format!("workspace {workspace} in sandbox {sandbox} was not found: {error:#}"),
            )
        })?;
    let root = workspace_root_for(&metadata);
    let target = resolve_for_create(&root, path)?;
    if target.exists() && !target.is_dir() {
        return Err(ApiError::new(
            ErrorCode::PathNotAllowed,
            format!("{path} is not a directory"),
        ));
    }
    fs::create_dir_all(&target).map_err(|error| io_error(path, error))?;
    Ok(target)
}

pub(super) fn stat_file(
    request: &HttpRequest,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let path = required_path(request)?;
    let root = workspace_root(&env.config.state_dir, sandbox, workspace)?;
    let target = resolve(&root, &path)?;
    let metadata = fs::symlink_metadata(&target).map_err(|error| io_error(&path, error))?;
    Ok(entry_json(&path, &metadata))
}

/// `POST files/mkdir?path=&parents=` — create one directory, or the whole
/// chain when `parents=true`.
pub(super) fn mkdir(
    request: &HttpRequest,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let path = required_path(request)?;
    let parents = query_bool(request, "parents")?;
    let root = workspace_root(&env.config.state_dir, sandbox, workspace)?;
    // With parents, the intermediate directories do not exist yet, so the
    // strict resolver (which canonicalizes the parent) cannot be used.
    let target = if parents {
        resolve_for_create(&root, &path)?
    } else {
        resolve(&root, &path)?
    };
    let result = if parents {
        fs::create_dir_all(&target)
    } else {
        fs::create_dir(&target)
    };
    result.map_err(|error| io_error(&path, error))?;
    Ok(json!({ "path": path, "created": true }))
}

/// `DELETE files?path=&recursive=` — remove a file or (with `recursive`)
/// a directory tree. The workspace root itself is never removable here.
pub(super) fn remove_file(
    request: &HttpRequest,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let path = required_path(request)?;
    let recursive = query_bool(request, "recursive")?;
    let root = workspace_root(&env.config.state_dir, sandbox, workspace)?;
    let target = resolve(&root, &path)?;
    if target == root {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "refusing to remove the workspace root",
        )
        .with_details(json!({ "path": path })));
    }
    let metadata = fs::symlink_metadata(&target).map_err(|error| io_error(&path, error))?;
    if metadata.is_dir() {
        if !recursive {
            return Err(ApiError::new(
                ErrorCode::PathNotAllowed,
                format!("{path} is a directory; pass recursive=true to remove it"),
            )
            .with_details(json!({ "path": path })));
        }
        fs::remove_dir_all(&target).map_err(|error| io_error(&path, error))?;
    } else {
        fs::remove_file(&target).map_err(|error| io_error(&path, error))?;
    }
    Ok(json!({ "path": path, "removed": true }))
}

fn resolve_pair(root: &Path, body: &Value) -> Result<(String, String, PathBuf, PathBuf), ApiError> {
    let from = body_path(body, "from")?;
    let to = body_path(body, "to")?;
    Ok((
        from.clone(),
        to.clone(),
        resolve(root, &from)?,
        resolve(root, &to)?,
    ))
}

/// `POST files/rename {from, to, overwrite}` — move within the workspace.
pub(super) fn rename_file(
    _request: &HttpRequest,
    body: &Value,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let root = workspace_root(&env.config.state_dir, sandbox, workspace)?;
    let (from, to, source, destination) = resolve_pair(&root, body)?;
    let overwrite = body_bool(body, "overwrite", false);
    if source == root || destination == root {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "refusing to rename the workspace root",
        ));
    }
    let source_meta = fs::symlink_metadata(&source).map_err(|error| io_error(&from, error))?;
    if let Ok(dest_meta) = fs::symlink_metadata(&destination) {
        if !overwrite {
            return Err(
                ApiError::new(ErrorCode::PathExists, format!("{to} already exists"))
                    .with_details(json!({ "path": to })),
            );
        }
        if dest_meta.is_dir()
            && !source_meta.is_dir()
            && dest_meta.file_type().is_symlink() == source_meta.file_type().is_symlink()
        {
            return Err(
                ApiError::new(ErrorCode::PathNotAllowed, format!("{to} is a directory"))
                    .with_details(json!({ "path": to })),
            );
        }
    }
    if let Some(parent) = destination.parent() {
        if !parent.is_dir() {
            return Err(ApiError::new(
                ErrorCode::PathNotFound,
                format!("parent directory of {to} does not exist"),
            )
            .with_details(json!({ "path": to })));
        }
    }
    fs::rename(&source, &destination).map_err(|error| io_error(&from, error))?;
    Ok(json!({ "from": from, "to": to, "renamed": true }))
}

fn copy_tree(source: &Path, destination: &Path) -> std::io::Result<u64> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(source)?;
        std::os::unix::fs::symlink(&target, destination)?;
        return Ok(0);
    }
    if metadata.is_dir() {
        fs::create_dir_all(destination)?;
        let mut total = 0u64;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            total += copy_tree(&entry.path(), &destination.join(entry.file_name()))?;
        }
        return Ok(total);
    }
    fs::copy(source, destination)
}

fn tree_bytes(path: &Path) -> std::io::Result<u64> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        let mut total = 0u64;
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            total += tree_bytes(&entry.path())?;
        }
        Ok(total)
    } else {
        Ok(metadata.len())
    }
}

/// `POST files/copy {from, to, overwrite, recursive}` — copy within the
/// workspace. Directories need `recursive: true`.
pub(super) fn copy_file(
    _request: &HttpRequest,
    body: &Value,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let workspace_metadata =
        workspace::workspace_metadata(&env.config.state_dir, sandbox, workspace).map_err(
            |error| {
                ApiError::new(
                    ErrorCode::WorkspaceNotFound,
                    format!("workspace {workspace} in sandbox {sandbox} was not found: {error:#}"),
                )
            },
        )?;
    let root = workspace_root_for(&workspace_metadata);
    let (from, to, source, destination) = resolve_pair(&root, body)?;
    let overwrite = body_bool(body, "overwrite", false);
    let recursive = body_bool(body, "recursive", false);
    let source_meta = fs::symlink_metadata(&source).map_err(|error| io_error(&from, error))?;
    if source_meta.is_dir() && !recursive {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            format!("{from} is a directory; pass recursive=true to copy it"),
        )
        .with_details(json!({ "path": from })));
    }
    if destination.exists() && !overwrite {
        return Err(
            ApiError::new(ErrorCode::PathExists, format!("{to} already exists"))
                .with_details(json!({ "path": to })),
        );
    }
    if let Some(parent) = destination.parent() {
        if !parent.is_dir() {
            return Err(ApiError::new(
                ErrorCode::PathNotFound,
                format!("parent directory of {to} does not exist"),
            )
            .with_details(json!({ "path": to })));
        }
    }
    let growth = tree_bytes(&source).map_err(|error| io_error(&from, error))?;
    ensure_disk_space(
        &workspace_metadata,
        &root,
        &to,
        growth,
        env,
        sandbox,
        workspace,
    )?;
    let copied = copy_tree(&source, &destination).map_err(|error| io_error(&from, error))?;
    Ok(json!({ "from": from, "to": to, "bytes_copied": copied }))
}

/// `GET files/checksum?path=` — streaming SHA-256 of one regular file.
pub(super) fn checksum(
    request: &HttpRequest,
    sandbox: &str,
    workspace: &str,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    use sha2::Digest;
    let path = required_path(request)?;
    let root = workspace_root(&env.config.state_dir, sandbox, workspace)?;
    let target = resolve(&root, &path)?;
    let metadata = fs::metadata(&target).map_err(|error| io_error(&path, error))?;
    if !metadata.is_file() {
        return Err(ApiError::new(
            ErrorCode::PathNotAllowed,
            format!("{path} is not a regular file"),
        )
        .with_details(json!({ "path": path })));
    }
    let mut file = File::open(&target).map_err(|error| io_error(&path, error))?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error(&path, error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(json!({
        "path": path,
        "algorithm": "sha256",
        "hex": format!("{:x}", hasher.finalize()),
        "size": metadata.len(),
    }))
}
