mod error;
pub mod exec_stream;
mod flow;
pub mod lease;
pub mod resources;
pub mod ssh;
pub mod stream;
pub mod testing;
mod tls;

pub use error::ClientError;
pub use exec_stream::{ExecStream, ExecStreamOptions};
pub use lease::BoundLease;
pub use resources::with_retry;
pub use resources::{
    CloneOptions, EventStream, Leases, Operations, Sandbox, Snapshots, Templates, Workspace,
    WorkspaceFiles,
};
pub use stream::{FrameStream, SnapshotUploadTarget};
pub use tls::TlsOptions;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use enclave_protocol::envelope::Envelope;
use enclave_protocol::http::Method;
use enclave_protocol::version::{
    CLIENT_HEADER, IDEMPOTENCY_HEADER, PROJECT_HEADER, PROTOCOL_HEADER, PROTOCOL_VERSION,
};
use serde_json::Value;

thread_local! {
    static LAST_OPERATION_ID: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// The operation id from the most recent envelope on this thread, if any.
///
/// Mutating CLI commands print it so the operator can tie the command they
/// typed to the journal record and log lines for the work it caused.
pub fn last_operation_id() -> Option<String> {
    LAST_OPERATION_ID.with(|id| id.borrow().clone())
}

fn note_operation_id(operation_id: &str) {
    if operation_id.is_empty() {
        return;
    }
    LAST_OPERATION_ID.with(|id| *id.borrow_mut() = Some(operation_id.to_string()));
}

/// Whether the error means no daemon is listening, for autostart decisions.
pub fn is_daemon_unreachable(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<ClientError>()
            .is_some_and(ClientError::is_unreachable)
    })
}

/// Reject a socket path that is a symlink, not a socket, or accessible to
/// callers who should not reach the daemon.
pub(crate) fn verify_socket(path: &Path) -> Result<()> {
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

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub socket_path: PathBuf,
    pub client_name: String,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub max_response_bytes: usize,
    pub project: Option<String>,
    pub tls: Option<TlsOptions>,
    pub token: Option<String>,
}

impl ClientConfig {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            client_name: format!("enclave-client-rust/{}", env!("CARGO_PKG_VERSION")),
            read_timeout: Duration::from_secs(300),
            write_timeout: Duration::from_secs(300),
            max_response_bytes: 64 * 1024 * 1024,
            project: std::env::var("ENCLAVE_PROJECT").ok(),
            tls: TlsOptions::from_env(),
            token: std::env::var("ENCLAVE_TOKEN").ok(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Client {
    config: ClientConfig,
}

/// A fresh idempotency key for one mutating call. Pass it back explicitly to
/// make retries of the same logical call deduplicate.
pub fn new_idempotency_key() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Client {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            config: ClientConfig::new(socket_path),
        }
    }

    pub fn with_config(config: ClientConfig) -> Self {
        Self { config }
    }

    pub fn with_project(&self, project: impl Into<String>) -> Self {
        let mut config = self.config.clone();
        config.project = Some(project.into());
        Self { config }
    }

    pub fn with_client_name(&self, client_name: impl Into<String>) -> Self {
        let mut config = self.config.clone();
        config.client_name = client_name.into();
        Self { config }
    }

    pub fn with_token(&self, token: impl Into<String>) -> Self {
        let mut config = self.config.clone();
        config.token = Some(token.into());
        Self { config }
    }

    pub fn with_tls(&self, tls: TlsOptions) -> Self {
        let mut config = self.config.clone();
        config.tls = Some(tls);
        Self { config }
    }

    pub(crate) fn project_header(&self) -> String {
        self.config
            .project
            .as_deref()
            .map(|project| format!("{PROJECT_HEADER}: {project}\r\n"))
            .unwrap_or_default()
    }

    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    pub fn get(&self, path: &str) -> Result<Value, ClientError> {
        self.request(Method::Get, path, None, None)
    }

    pub fn wait_ready(&self, timeout: Duration) -> Result<(), ClientError> {
        let started = std::time::Instant::now();
        loop {
            match self.get("/v1/daemon/wait-ready?timeout_ms=1000") {
                Ok(_) => return Ok(()),
                Err(error) if error.code() == Some(enclave_protocol::ErrorCode::DaemonDraining) => {
                    return Err(error)
                }
                Err(error) if error.is_unreachable() => {}
                Err(error) => return Err(error),
            }
            if started.elapsed() >= timeout {
                return Err(ClientError::Protocol(format!(
                    "daemon at {} did not become ready within {} ms",
                    self.config.socket_path.display(),
                    timeout.as_millis()
                )));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn post(&self, path: &str, body: Option<&Value>) -> Result<Value, ClientError> {
        self.request(Method::Post, path, body, None)
    }

    pub fn put(&self, path: &str, body: Option<&Value>) -> Result<Value, ClientError> {
        self.request(Method::Put, path, body, None)
    }

    pub fn delete(&self, path: &str) -> Result<Value, ClientError> {
        self.request(Method::Delete, path, None, None)
    }

    pub fn get_bytes(&self, path: &str) -> Result<Vec<u8>, ClientError> {
        let response = self.send(
            Method::Get,
            path,
            &[],
            "application/octet-stream",
            None,
            None,
        )?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(api_error(response))
        }
    }

    pub fn post_bytes(&self, path: &str, body: &[u8]) -> Result<Value, ClientError> {
        self.send(
            Method::Post,
            path,
            body,
            "application/octet-stream",
            None,
            None,
        )
        .and_then(envelope_data)
    }

    pub fn get_text(&self, path: &str) -> Result<String, ClientError> {
        let response = self.send(Method::Get, path, &[], "text/plain", None, None)?;
        if !(200..300).contains(&response.status) {
            return Err(api_error(response));
        }
        String::from_utf8(response.body)
            .map_err(|error| ClientError::Protocol(format!("response is not UTF-8: {error}")))
    }

    pub fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, ClientError> {
        if !path.starts_with('/') {
            return Err(ClientError::Protocol(
                "request path must start with '/'".to_string(),
            ));
        }
        let payload = match body {
            Some(value) => serde_json::to_vec(value)
                .map_err(|error| ClientError::Protocol(format!("invalid request body: {error}")))?,
            None => Vec::new(),
        };
        let response = self.send(
            method,
            path,
            &payload,
            "application/json",
            idempotency_key,
            None,
        )?;
        envelope_data(response)
    }

    /// A request that names its own operation id, so the caller can cancel or
    /// wait on it before the first response arrives. The id must be a UUID;
    /// anything else is ignored by the daemon in favor of a fresh id.
    pub fn request_with_operation(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
        operation_id: &str,
    ) -> Result<Value, ClientError> {
        if !path.starts_with('/') {
            return Err(ClientError::Protocol(
                "request path must start with '/'".to_string(),
            ));
        }
        let payload = match body {
            Some(value) => serde_json::to_vec(value)
                .map_err(|error| ClientError::Protocol(format!("invalid request body: {error}")))?,
            None => Vec::new(),
        };
        let response = self.send(
            method,
            path,
            &payload,
            "application/json",
            idempotency_key,
            Some(operation_id),
        )?;
        envelope_data(response)
    }

    pub fn read_file(
        &self,
        sandbox: &str,
        workspace: &str,
        path: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let target = format!(
            "/v1/sandboxes/{}/workspaces/{}/files?path={}",
            encode(sandbox),
            encode(workspace),
            encode(path)
        );
        let response = self.send(
            Method::Get,
            &target,
            &[],
            "application/octet-stream",
            None,
            None,
        )?;
        if (200..300).contains(&response.status) {
            Ok(response.body)
        } else {
            Err(api_error(response))
        }
    }

    pub fn write_file(
        &self,
        sandbox: &str,
        workspace: &str,
        path: &str,
        bytes: &[u8],
        overwrite: bool,
    ) -> Result<Value, ClientError> {
        let target = format!(
            "/v1/sandboxes/{}/workspaces/{}/files?path={}&overwrite={}",
            encode(sandbox),
            encode(workspace),
            encode(path),
            overwrite
        );
        self.send(
            Method::Put,
            &target,
            bytes,
            "application/octet-stream",
            None,
            None,
        )
        .and_then(envelope_data)
    }

    pub fn list_files(
        &self,
        sandbox: &str,
        workspace: &str,
        path: &str,
        recursive: bool,
    ) -> Result<Value, ClientError> {
        let target = format!(
            "/v1/sandboxes/{}/workspaces/{}/ls?path={}&recursive={}",
            encode(sandbox),
            encode(workspace),
            encode(path),
            recursive
        );
        self.get(&target)
    }

    pub(crate) fn open_raw_stream(&self) -> Result<tls::ClientStream, ClientError> {
        match &self.config.tls {
            Some(tls) => tls::connect(tls, self.config.read_timeout, self.config.write_timeout),
            None => {
                if !self.config.socket_path.exists() {
                    return Err(ClientError::SocketMissing(self.config.socket_path.clone()));
                }
                crate::verify_socket(&self.config.socket_path)
                    .map_err(|error| ClientError::Protocol(format!("{error:#}")))?;
                let stream = UnixStream::connect(&self.config.socket_path).map_err(|source| {
                    ClientError::ConnectionFailed {
                        socket_path: self.config.socket_path.clone(),
                        source,
                    }
                })?;
                stream
                    .set_read_timeout(Some(self.config.read_timeout))
                    .map_err(|source| ClientError::Io {
                        context: "failed to set socket read timeout",
                        source,
                    })?;
                stream
                    .set_write_timeout(Some(self.config.write_timeout))
                    .map_err(|source| ClientError::Io {
                        context: "failed to set socket write timeout",
                        source,
                    })?;
                Ok(tls::ClientStream::Unix(stream))
            }
        }
    }

    pub(crate) fn request_headers(&self) -> Vec<(String, String)> {
        let mut headers = vec![
            (PROTOCOL_HEADER.to_string(), PROTOCOL_VERSION.to_string()),
            (CLIENT_HEADER.to_string(), self.config.client_name.clone()),
        ];
        if let Some(project) = self.config.project.as_deref() {
            headers.push((
                enclave_protocol::version::PROJECT_HEADER.to_string(),
                project.to_string(),
            ));
        }
        if let Some(token) = self.config.token.as_deref() {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        headers
    }

    fn send(
        &self,
        method: Method,
        path: &str,
        body: &[u8],
        content_type: &str,
        idempotency_key: Option<&str>,
        operation_id: Option<&str>,
    ) -> Result<RawResponse, ClientError> {
        let mut stream = self.open_raw_stream()?;

        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: enclave\r\n{}: {}\r\n{}: {}\r\nConnection: close\r\n",
            method.as_str(),
            path,
            PROTOCOL_HEADER,
            PROTOCOL_VERSION,
            CLIENT_HEADER,
            self.config.client_name,
        );
        request.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        ));
        if let Some(key) = idempotency_key {
            request.push_str(&format!("{IDEMPOTENCY_HEADER}: {key}\r\n"));
        }
        if let Some(id) = operation_id {
            request.push_str(&format!(
                "{}: {id}\r\n",
                enclave_protocol::version::OPERATION_HEADER
            ));
        }
        if let Some(project) = self.config.project.as_deref() {
            request.push_str(&format!(
                "{}: {project}\r\n",
                enclave_protocol::version::PROJECT_HEADER
            ));
        }
        if let Some(token) = self.config.token.as_deref() {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|source| ClientError::Io {
                context: "failed to write request headers",
                source,
            })?;
        stream.write_all(body).map_err(|source| ClientError::Io {
            context: "failed to write request body",
            source,
        })?;
        stream.flush().map_err(|source| ClientError::Io {
            context: "failed to flush request",
            source,
        })?;
        read_response(stream, self.config.max_response_bytes)
    }
}

fn envelope_data(response: RawResponse) -> Result<Value, ClientError> {
    let envelope: Envelope<Value> = serde_json::from_slice(&response.body).map_err(|error| {
        ClientError::Protocol(format!(
            "invalid control response (status {}): {}",
            response.status, error
        ))
    })?;
    note_operation_id(&envelope.operation_id);
    if envelope.schema_version != PROTOCOL_VERSION {
        return Err(ClientError::Protocol(format!(
            "unsupported response schema version {}",
            envelope.schema_version
        )));
    }
    if !envelope.ok {
        return Err(ClientError::Api(envelope.error.unwrap_or_else(|| {
            enclave_protocol::ApiError::new(
                enclave_protocol::ErrorCode::Internal,
                "daemon reported failure without an error body",
            )
        })));
    }
    if !(200..300).contains(&response.status) {
        return Err(ClientError::Protocol(format!(
            "daemon returned success envelope with HTTP status {}",
            response.status
        )));
    }
    Ok(envelope.data.unwrap_or(Value::Null))
}

fn api_error(response: RawResponse) -> ClientError {
    match serde_json::from_slice::<Envelope<Value>>(&response.body) {
        Ok(envelope) => ClientError::Api(envelope.error.unwrap_or_else(|| {
            enclave_protocol::ApiError::new(
                enclave_protocol::ErrorCode::Internal,
                format!("daemon returned HTTP status {}", response.status),
            )
        })),
        Err(error) => ClientError::Protocol(format!(
            "invalid error response (status {}): {error}",
            response.status
        )),
    }
}

fn encode(raw: &str) -> String {
    let mut encoded = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

#[derive(Debug)]
struct RawResponse {
    status: u16,
    _headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn read_response(stream: impl Read, max_bytes: usize) -> Result<RawResponse, ClientError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|source| ClientError::Io {
            context: "failed to read response status",
            source,
        })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(ClientError::Protocol(format!(
            "invalid HTTP response status line {status_line:?}"
        )));
    }
    let status = parts
        .next()
        .and_then(|raw| raw.parse::<u16>().ok())
        .ok_or_else(|| ClientError::Protocol("missing HTTP response status".into()))?;

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|source| ClientError::Io {
                context: "failed to read response headers",
                source,
            })?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        if line.is_empty() {
            return Err(ClientError::Protocol(
                "response ended inside headers".into(),
            ));
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|raw| raw.parse::<usize>().ok());
    let mut body = Vec::new();
    match content_length {
        Some(length) => {
            if length > max_bytes {
                return Err(ClientError::Protocol(format!(
                    "daemon response of {length} bytes exceeds the {max_bytes}-byte limit"
                )));
            }
            body.resize(length, 0);
            reader
                .read_exact(&mut body)
                .map_err(|source| ClientError::Io {
                    context: "failed to read response body",
                    source,
                })?;
        }
        None => {
            reader
                .take((max_bytes + 1) as u64)
                .read_to_end(&mut body)
                .map_err(|source| ClientError::Io {
                    context: "failed to read response body",
                    source,
                })?;
            if body.len() > max_bytes {
                return Err(ClientError::Protocol(
                    "daemon response exceeds the response limit".into(),
                ));
            }
        }
    }
    Ok(RawResponse {
        status,
        _headers: headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    fn server(body: String) -> (PathBuf, std::thread::JoinHandle<()>) {
        let dir = std::env::temp_dir().join(format!("enclave-api-{}", unique()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("manager.sock");
        let listener = UnixListener::bind(&path).expect("bind socket");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).expect("read");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).expect("write");
        });
        (path, handle)
    }

    fn unique() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        )
    }

    #[test]
    fn parses_success_envelopes() {
        let (path, server) = server(
            r#"{"schema_version":1,"ok":true,"operation_id":"op-1","data":{"name":"demo"}}"#.into(),
        );
        let value = Client::new(&path).get("/v1/sandboxes/demo").expect("get");
        assert_eq!(value["name"], "demo");
        server.join().expect("server");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn typed_api_errors_preserve_the_code() {
        let (path, server) = server(
            r#"{"schema_version":1,"ok":false,"operation_id":"op-2","error":{"code":"WORKSPACE_STOPPED","message":"stopped","retryable":false}}"#.into(),
        );
        let error = Client::new(&path)
            .get("/v1/sandboxes/demo/workspaces/app")
            .expect_err("api error");
        assert_eq!(
            error.code(),
            Some(enclave_protocol::ErrorCode::WorkspaceStopped)
        );
        server.join().expect("server");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }
}
