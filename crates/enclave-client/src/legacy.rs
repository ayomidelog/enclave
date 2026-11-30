use std::path::Path;

use anyhow::{bail, Context, Result};
use serde_json::Value;

pub const JSON_ESCAPE_WORST_CASE: usize = 6;
pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

thread_local! {
    static LAST_OPERATION_ID: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

pub fn last_operation_id() -> Option<String> {
    LAST_OPERATION_ID.with(|id| id.borrow().clone())
}

#[derive(Debug, Clone)]
pub struct LegacyConfig {
    pub read_timeout: std::time::Duration,
    pub write_timeout: std::time::Duration,
    pub max_response_bytes: usize,
    pub project: Option<String>,
    pub operation_id: Option<String>,
    pub tls: Option<crate::TlsOptions>,
}

impl LegacyConfig {
    pub fn new(read_timeout: std::time::Duration, write_timeout: std::time::Duration) -> Self {
        Self {
            read_timeout,
            write_timeout,
            max_response_bytes: 512 * 1024,
            project: std::env::var("ENCLAVE_PROJECT").ok(),
            operation_id: None,
            tls: crate::TlsOptions::from_env(),
        }
    }

    pub fn max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    pub fn with_operation_id(mut self, operation_id: impl Into<String>) -> Self {
        self.operation_id = Some(operation_id.into());
        self
    }

    pub fn with_project(mut self, project: impl Into<String>) -> Self {
        self.project = Some(project.into());
        self
    }

    pub fn with_tls(mut self, tls: crate::TlsOptions) -> Self {
        self.tls = Some(tls);
        self
    }
}

pub fn send_request(
    socket_path: &Path,
    action: &str,
    params: Value,
    config: &LegacyConfig,
) -> Result<Value> {
    send_request_response(socket_path, action, params, config).map(|response| response.result)
}

#[derive(Debug, Clone)]
pub struct LegacyResponse {
    pub result: Value,
    pub operation_id: Option<String>,
}

pub fn send_request_response(
    socket_path: &Path,
    action: &str,
    params: Value,
    config: &LegacyConfig,
) -> Result<LegacyResponse> {
    let mut stream = connect(socket_path, config)?;
    let request = serde_json::json!({
        "action": action,
        "params": params,
        "project": config.project,
        "operation_id": config.operation_id,
    });
    write_line(&mut stream, &serde_json::to_vec(&request)?)?;
    let line = read_line(stream, config.max_response_bytes)?;
    parse_payload(&line)
}

fn connect(socket_path: &Path, config: &LegacyConfig) -> Result<crate::tls::ClientStream> {
    if let Some(tls) = &config.tls {
        return crate::tls::connect(tls, config.read_timeout, config.write_timeout)
            .map_err(anyhow::Error::new);
    }
    if !socket_path.exists() {
        return Err(anyhow::Error::new(Unreachable::SocketMissing(
            socket_path.to_path_buf(),
        )));
    }
    verify_socket(socket_path)?;
    let stream = std::os::unix::net::UnixStream::connect(socket_path).map_err(|source| {
        Unreachable::ConnectionFailed {
            socket_path: socket_path.to_path_buf(),
            source,
        }
    })?;
    stream
        .set_read_timeout(Some(config.read_timeout))
        .context("failed to set daemon read timeout")?;
    stream
        .set_write_timeout(Some(config.write_timeout))
        .context("failed to set daemon write timeout")?;
    Ok(crate::tls::ClientStream::Unix(stream))
}

fn write_line(stream: &mut impl std::io::Write, payload: &[u8]) -> Result<()> {
    stream.write_all(payload)?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    Ok(())
}

fn read_line(stream: impl std::io::Read, max_response_bytes: usize) -> Result<String> {
    use std::io::{BufRead, BufReader, Read};
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    let mut limited = reader.by_ref().take((max_response_bytes + 1) as u64);
    limited
        .read_line(&mut line)
        .context("failed reading daemon response")?;
    if line.trim().is_empty() {
        bail!("daemon returned empty response");
    }
    if line.len() > max_response_bytes {
        bail!("daemon response exceeded maximum size");
    }
    if !line.ends_with('\n') {
        bail!("daemon response was not newline-terminated");
    }
    Ok(line)
}

fn parse_payload(line: &str) -> Result<LegacyResponse> {
    use serde::Deserialize;
    #[derive(Deserialize)]
    struct ResponsePayload {
        ok: bool,
        result: Option<Value>,
        error: Option<String>,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        operation_id: Option<String>,
    }
    let response: ResponsePayload =
        serde_json::from_str(line).context("invalid daemon response payload")?;
    LAST_OPERATION_ID.with(|id| *id.borrow_mut() = response.operation_id.clone());
    if response.ok {
        return Ok(LegacyResponse {
            result: response.result.unwrap_or(Value::Null),
            operation_id: response.operation_id,
        });
    }
    let message = response
        .error
        .unwrap_or_else(|| "daemon returned an unknown error".to_string());
    let operation_id = response.operation_id;
    let rendered = match &operation_id {
        Some(id) => format!("{message} (operation {id})"),
        None => message.clone(),
    };
    match response.code {
        Some(code) => Err(anyhow::Error::new(crate::ClientError::Api(
            enclave_protocol::ApiError::new(legacy_code(&code, &message), rendered),
        ))),
        None => bail!("{rendered}"),
    }
}

fn legacy_code(code: &str, message: &str) -> enclave_protocol::ErrorCode {
    use enclave_protocol::ErrorCode;
    let lower = message.to_ascii_lowercase();
    match code {
        "invalid_request" => ErrorCode::InvalidArgument,
        "not_found" if lower.contains("workspace") => ErrorCode::WorkspaceNotFound,
        "not_found" if lower.contains("sandbox") => ErrorCode::SandboxNotFound,
        "not_found" => ErrorCode::PathNotFound,
        "conflict" if lower.contains("already exists") => ErrorCode::WorkspaceAlreadyExists,
        "conflict" if lower.contains("already running") => ErrorCode::WorkspaceAlreadyRunning,
        "conflict" if lower.contains("stopped") => ErrorCode::WorkspaceStopped,
        "conflict" => ErrorCode::RestartRequired,
        "rate_limited" => ErrorCode::RateLimited,
        "policy_denied" => ErrorCode::PolicyDenied,
        "project_forbidden" => ErrorCode::ProjectForbidden,
        "unsupported" => ErrorCode::UnsupportedCapability,
        "timeout" => ErrorCode::OperationTimeout,
        "cancelled" => ErrorCode::OperationCancelled,
        "cleanup_incomplete" => ErrorCode::CleanupIncomplete,
        _ => ErrorCode::Internal,
    }
}

pub fn verify_socket(path: &Path) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to stat socket {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("socket path {} must not be a symlink", path.display());
    }
    if !metadata.file_type().is_socket() {
        bail!("path {} is not a unix socket", path.display());
    }
    let euid = unsafe { libc::geteuid() };
    let mode = metadata.permissions().mode() & 0o777;
    if metadata.uid() != euid && !(mode & 0o020 != 0 && caller_in_group(metadata.gid())) {
        bail!(
            "socket {} is owned by uid {}, expected {} or membership in its group",
            path.display(),
            metadata.uid(),
            euid
        );
    }
    if mode & 0o002 != 0 {
        bail!(
            "socket {} is world writable (mode {:o}); expected owner or group access",
            path.display(),
            mode
        );
    }
    if mode & 0o020 != 0 && !caller_in_group(metadata.gid()) {
        bail!(
            "socket {} is group writable (mode {:o}) for a group the caller is not in",
            path.display(),
            mode
        );
    }
    Ok(())
}

fn caller_in_group(gid: u32) -> bool {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 || unsafe { libc::getegid() } == gid {
        return true;
    }
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count <= 0 {
        return false;
    }
    let mut groups = vec![0 as libc::gid_t; count as usize];
    let read = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    read > 0 && groups[..read as usize].contains(&gid)
}

#[derive(Debug)]
pub enum Unreachable {
    SocketMissing(std::path::PathBuf),
    ConnectionFailed {
        socket_path: std::path::PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for Unreachable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SocketMissing(socket_path) => write!(
                formatter,
                "daemon socket not found at {}. Start daemon with `enclave daemon start`.",
                socket_path.display()
            ),
            Self::ConnectionFailed {
                socket_path,
                source,
            } if source.kind() == std::io::ErrorKind::ConnectionRefused => write!(
                formatter,
                "daemon socket {} has nothing listening on it, so a previous daemon exited without cleaning up. Start daemon with `enclave daemon start`.",
                socket_path.display()
            ),
            Self::ConnectionFailed { socket_path, .. } => {
                write!(formatter, "failed to connect to daemon at {}", socket_path.display())
            }
        }
    }
}

impl std::error::Error for Unreachable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ConnectionFailed { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub fn is_daemon_unreachable(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<Unreachable>().is_some())
}
