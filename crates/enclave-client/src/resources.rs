//! Typed handles over the v1 control API.
//!
//! The handles borrow nothing: each owns a cloned [`Client`], which is only
//! configuration, so they can be passed around freely. Requests and responses
//! stay as JSON values, matching the transport layer, while paths, methods,
//! and idempotency are built once here instead of at every call site.

use serde_json::Value;

use crate::error::ClientError;
use crate::Client;

fn segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn mutating(
    client: &Client,
    method: enclave_protocol::http::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ClientError> {
    let key = crate::new_idempotency_key();
    client.request(method, path, body, Some(key.as_str()))
}

fn mutating_with_key(
    client: &Client,
    method: enclave_protocol::http::Method,
    path: &str,
    body: Option<&Value>,
    key: Option<&str>,
) -> Result<Value, ClientError> {
    match key {
        Some(key) => client.request(method, path, body, Some(key)),
        None => mutating(client, method, path, body),
    }
}

fn split_key(spec: &Value) -> (Value, Option<String>) {
    let mut body = spec.clone();
    let key = body
        .as_object_mut()
        .and_then(|object| object.remove("idempotency_key"))
        .and_then(|key| key.as_str().map(str::to_string));
    (body, key)
}

impl Client {
    pub fn events(&self, since: Option<u64>) -> Result<EventStream, ClientError> {
        EventStream::open(self, since)
    }

    pub fn sandbox(&self, name: impl Into<String>) -> Sandbox {
        Sandbox {
            client: self.clone(),
            name: name.into(),
        }
    }

    pub fn sandboxes(&self) -> Result<Value, ClientError> {
        self.get("/v1/sandboxes")
    }

    pub fn operations(&self) -> Operations {
        Operations {
            client: self.clone(),
        }
    }

    pub fn leases(&self) -> Leases {
        Leases {
            client: self.clone(),
        }
    }

    pub fn templates(&self) -> Templates {
        Templates {
            client: self.clone(),
        }
    }

    pub fn daemon_info(&self) -> Result<Value, ClientError> {
        self.get("/v1/daemon")
    }

    pub fn daemon_health(&self) -> Result<Value, ClientError> {
        self.get("/v1/daemon/health")
    }

    pub fn shutdown_project(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            self,
            enclave_protocol::http::Method::Post,
            "/v1/project/shutdown",
            Some(&body),
            key.as_deref(),
        )
    }
}

pub struct Sandbox {
    client: Client,
    name: String,
}

impl Sandbox {
    fn base(&self) -> String {
        format!("/v1/sandboxes/{}", segment(&self.name))
    }

    pub fn get(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

    pub fn ensure(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Put,
            &self.base(),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn delete(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            None,
        )
    }

    pub fn delete_waiting(&self, wait_for_leases_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "wait_for_leases_ms": wait_for_leases_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            Some(&body),
        )
    }

    pub fn start(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/start", self.base()),
            None,
        )
    }

    pub fn stop(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/stop", self.base()),
            None,
        )
    }

    pub fn pause(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/pause", self.base()),
            None,
        )
    }

    pub fn resume(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resume", self.base()),
            None,
        )
    }

    pub fn resize(&self, limits: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(limits);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resize", self.base()),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn workspace(&self, name: impl Into<String>) -> Workspace {
        Workspace {
            client: self.client.clone(),
            sandbox: self.name.clone(),
            name: name.into(),
        }
    }

    pub fn workspaces(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/workspaces", self.base()))
    }

    pub fn stats(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/stats", self.base()))
    }
}

pub struct Workspace {
    client: Client,
    sandbox: String,
    name: String,
}

impl Workspace {
    fn base(&self) -> String {
        format!(
            "/v1/sandboxes/{}/workspaces/{}",
            segment(&self.sandbox),
            segment(&self.name)
        )
    }

    pub fn get(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

    pub fn status(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/status", self.base()))
    }

    pub fn stats(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/stats", self.base()))
    }

    pub fn ensure(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Put,
            &self.base(),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn delete(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            None,
        )
    }

    pub fn delete_waiting(&self, wait_for_leases_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "wait_for_leases_ms": wait_for_leases_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &self.base(),
            Some(&body),
        )
    }

    pub fn start(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/start", self.base()),
            None,
        )
    }

    pub fn stop(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/stop", self.base()),
            None,
        )
    }

    pub fn pause(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/pause", self.base()),
            None,
        )
    }

    pub fn resume(&self) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resume", self.base()),
            None,
        )
    }

    pub fn resize(&self, limits: &Value, allow_restart: bool) -> Result<Value, ClientError> {
        let (body, key) = split_key(limits);
        let mut body = body;
        let object = body.as_object_mut().ok_or_else(|| {
            ClientError::Protocol("resize limits must be a JSON object".to_string())
        })?;
        object.insert("allow_restart".to_string(), Value::Bool(allow_restart));
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/resize", self.base()),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn wait(&self, condition: &str, timeout_ms: u64) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/wait?condition={}&timeout_ms={}",
            self.base(),
            segment(condition),
            timeout_ms
        ))
    }

    pub fn exec(&self, argv: &[String], options: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(options);
        let mut body = body;
        let object = body.as_object_mut().ok_or_else(|| {
            ClientError::Protocol("exec options must be a JSON object".to_string())
        })?;
        let argv = serde_json::to_value(argv)
            .map_err(|error| ClientError::Protocol(format!("invalid argv: {error}")))?;
        object.insert("argv".to_string(), argv);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/exec", self.base()),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn clone_to(
        &self,
        new_name: &str,
        from_snapshot: Option<&str>,
    ) -> Result<Value, ClientError> {
        self.clone_with_options(
            new_name,
            &CloneOptions {
                from_snapshot: from_snapshot.map(str::to_string),
                ..CloneOptions::default()
            },
        )
    }

    pub fn clone_with_options(
        &self,
        new_name: &str,
        options: &CloneOptions,
    ) -> Result<Value, ClientError> {
        let mut body = serde_json::json!({ "as": new_name });
        options.apply(&mut body);
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/clone", self.base()),
            Some(&body),
        )
    }

    pub fn clone_many(
        &self,
        names: &[String],
        options: &CloneOptions,
    ) -> Result<Value, ClientError> {
        let mut body = serde_json::json!({ "names": names });
        options.apply(&mut body);
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/clone", self.base()),
            Some(&body),
        )
    }

    pub fn network(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/network", self.base()))
    }

    pub fn set_network(&self, policy: &Value) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "network": policy });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Put,
            &format!("{}/network", self.base()),
            Some(&body),
        )
    }

    pub fn network_summary(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/network/summary", self.base()))
    }

    pub fn network_log(
        &self,
        verdict: Option<&str>,
        since_seq: u64,
        limit: u64,
    ) -> Result<Value, ClientError> {
        let mut path = format!(
            "{}/network/log?since_seq={since_seq}&limit={limit}",
            self.base()
        );
        if let Some(verdict) = verdict {
            path.push_str(&format!("&verdict={verdict}"));
        }
        self.client.get(&path)
    }

    pub fn processes(&self, tree: bool) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/processes{}",
            self.base(),
            if tree { "?tree=true" } else { "" }
        ))
    }

    pub fn process(&self, pid: u32) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/processes/{pid}", self.base()))
    }

    pub fn signal_process(&self, pid: u32, signal: &str) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "signal": signal });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/{pid}/signal", self.base()),
            Some(&body),
        )
    }

    pub fn kill_process(&self, pid: u32) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/{pid}/kill", self.base()),
            None,
        )
    }

    pub fn kill_all_processes(&self, grace_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "grace_ms": grace_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/processes/kill-all", self.base()),
            Some(&body),
        )
    }

    pub fn jobs(&self) -> Result<Value, ClientError> {
        self.client.get(&format!("{}/jobs", self.base()))
    }

    pub fn cancel_job(&self, job_id: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/jobs/{}/cancel", self.base(), segment(job_id)),
            None,
        )
    }

    pub fn snapshots(&self) -> Snapshots {
        Snapshots {
            client: self.client.clone(),
            sandbox: self.sandbox.clone(),
            workspace: self.name.clone(),
        }
    }

    pub fn files(&self) -> WorkspaceFiles {
        WorkspaceFiles {
            client: self.client.clone(),
            sandbox: self.sandbox.clone(),
            workspace: self.name.clone(),
        }
    }
}

/// Options for [`Workspace::clone_with_options`] and [`Workspace::clone_many`].
#[derive(Debug, Clone, Default)]
pub struct CloneOptions {
    pub from_snapshot: Option<String>,
    pub quiesce: bool,
    pub keep_partial: bool,
    pub limits: Option<Value>,
}

impl CloneOptions {
    fn apply(&self, body: &mut Value) {
        if let Some(snapshot) = &self.from_snapshot {
            body["from_snapshot"] = Value::String(snapshot.clone());
        }
        if self.quiesce {
            body["quiesce"] = Value::Bool(true);
        }
        if self.keep_partial {
            body["keep_partial"] = Value::Bool(true);
        }
        if let Some(limits) = &self.limits {
            body["limits"] = limits.clone();
        }
    }
}

pub struct Snapshots {
    client: Client,
    sandbox: String,
    workspace: String,
}

impl Snapshots {
    fn base(&self) -> String {
        format!(
            "/v1/sandboxes/{}/workspaces/{}/snapshots",
            segment(&self.sandbox),
            segment(&self.workspace)
        )
    }

    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get(&self.base())
    }

    pub fn create(&self, name: Option<&str>) -> Result<Value, ClientError> {
        let body = match name {
            Some(name) => serde_json::json!({ "name": name }),
            None => serde_json::json!({}),
        };
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &self.base(),
            Some(&body),
        )
    }

    pub fn restore(&self, name: &str) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "snapshot": name });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("{}/{}/restore", self.base(), segment(name)),
            Some(&body),
        )
    }

    pub fn delete(&self, name: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &format!("{}/{}", self.base(), segment(name)),
            None,
        )
    }

    pub fn verify(&self, name: &str) -> Result<Value, ClientError> {
        self.client
            .get(&format!("{}/{}/verify", self.base(), segment(name)))
    }

    pub fn diff(&self, before: &str, after: &str) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "{}/diff?a={}&b={}",
            self.base(),
            segment(before),
            segment(after)
        ))
    }

    pub fn download_archive(
        &self,
        name: &str,
        offset: u64,
    ) -> Result<crate::stream::FrameStream, ClientError> {
        self.client
            .stream_snapshot_archive(&self.sandbox, &self.workspace, name, offset)
    }

    pub fn upload_chunk(
        &self,
        session: &str,
        offset: u64,
        final_chunk: bool,
        chunk: &[u8],
        name: Option<&str>,
        replace: bool,
    ) -> Result<Value, ClientError> {
        self.client.upload_snapshot_chunk(
            &crate::stream::SnapshotUploadTarget {
                sandbox: &self.sandbox,
                workspace: &self.workspace,
                session,
                offset,
                final_chunk,
                name,
                replace,
            },
            chunk,
        )
    }
}

pub struct WorkspaceFiles {
    client: Client,
    sandbox: String,
    workspace: String,
}

impl WorkspaceFiles {
    pub fn read(&self, path: &str) -> Result<Vec<u8>, ClientError> {
        self.client.read_file(&self.sandbox, &self.workspace, path)
    }

    pub fn write(&self, path: &str, bytes: &[u8], overwrite: bool) -> Result<Value, ClientError> {
        self.client
            .write_file(&self.sandbox, &self.workspace, path, bytes, overwrite)
    }

    pub fn list(&self, path: &str, recursive: bool) -> Result<Value, ClientError> {
        self.client
            .list_files(&self.sandbox, &self.workspace, path, recursive)
    }
}

pub struct Operations {
    client: Client,
}

impl Operations {
    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get("/v1/operations")
    }

    pub fn get(&self, id: &str) -> Result<Value, ClientError> {
        self.client.get(&format!("/v1/operations/{}", segment(id)))
    }

    pub fn wait(&self, id: &str, timeout_ms: u64) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "/v1/operations/{}/wait?timeout_ms={}",
            segment(id),
            timeout_ms
        ))
    }

    pub fn cancel(&self, id: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("/v1/operations/{}/cancel", segment(id)),
            None,
        )
    }

    pub fn wait_for(
        &self,
        id: &str,
        timeout: std::time::Duration,
        mut on_progress: impl FnMut(&Value),
    ) -> Result<Value, ClientError> {
        let started = std::time::Instant::now();
        let mut seen = usize::MAX;
        loop {
            // The server-side wait only returns terminal states, which would
            // swallow progress callbacks, so this polls like the other SDKs.
            let operation = self.get(id)?;
            let phases = operation
                .get("phases")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if phases != seen {
                seen = phases;
                on_progress(&operation);
            }
            let state = operation.get("state").and_then(Value::as_str).unwrap_or("");
            if state != "queued" && state != "running" {
                return Ok(operation);
            }
            if started.elapsed() >= timeout {
                return Err(ClientError::Protocol(format!(
                    "operation {id} did not finish within {} ms",
                    timeout.as_millis()
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }
}

pub struct Leases {
    client: Client,
}

impl Leases {
    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get("/v1/leases")
    }

    pub fn get(&self, id: &str) -> Result<Value, ClientError> {
        self.client.get(&format!("/v1/leases/{}", segment(id)))
    }

    pub fn acquire(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            "/v1/leases",
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn renew(&self, id: &str, ttl_ms: u64) -> Result<Value, ClientError> {
        let body = serde_json::json!({ "ttl_ms": ttl_ms });
        mutating(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!("/v1/leases/{}/renew", segment(id)),
            Some(&body),
        )
    }

    pub fn release(&self, id: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &format!("/v1/leases/{}", segment(id)),
            None,
        )
    }
}

pub struct Templates {
    client: Client,
}

impl Templates {
    pub fn list(&self) -> Result<Value, ClientError> {
        self.client.get("/v1/templates")
    }

    pub fn get(&self, name: &str, version: &str) -> Result<Value, ClientError> {
        self.client.get(&format!(
            "/v1/templates/{}/{}",
            segment(name),
            segment(version)
        ))
    }

    pub fn build(&self, spec: &Value) -> Result<Value, ClientError> {
        let (body, key) = split_key(spec);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            "/v1/templates",
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn instantiate(
        &self,
        name: &str,
        version: &str,
        target: &Value,
    ) -> Result<Value, ClientError> {
        let (body, key) = split_key(target);
        mutating_with_key(
            &self.client,
            enclave_protocol::http::Method::Post,
            &format!(
                "/v1/templates/{}/{}/instantiate",
                segment(name),
                segment(version)
            ),
            Some(&body),
            key.as_deref(),
        )
    }

    pub fn remove(&self, name: &str, version: &str) -> Result<Value, ClientError> {
        mutating(
            &self.client,
            enclave_protocol::http::Method::Delete,
            &format!("/v1/templates/{}/{}", segment(name), segment(version)),
            None,
        )
    }
}

pub struct EventStream {
    reader: std::io::BufReader<crate::tls::ClientStream>,
}

impl EventStream {
    fn open(client: &Client, since: Option<u64>) -> Result<Self, ClientError> {
        use std::io::{BufRead, Write};
        let mut stream = client.open_raw_stream()?;
        let mut request = format!(
            "GET /v1/events{} HTTP/1.1\r\nHost: enclave\r\n",
            since
                .map(|cursor| format!("?since={cursor}"))
                .unwrap_or_default()
        );
        for (name, value) in client.request_headers() {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|source| ClientError::Io {
                context: "failed to send events request",
                source,
            })?;
        let mut reader = std::io::BufReader::new(stream);
        let mut status = String::new();
        reader
            .read_line(&mut status)
            .map_err(|source| ClientError::Io {
                context: "failed to read events response",
                source,
            })?;
        if !status.contains(" 200") {
            return Err(ClientError::Protocol(format!(
                "events stream rejected: {}",
                status.trim()
            )));
        }
        loop {
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|source| ClientError::Io {
                    context: "failed to read events headers",
                    source,
                })?;
            if line.trim().is_empty() {
                break;
            }
        }
        Ok(Self { reader })
    }

    pub fn next_event(&mut self) -> Option<Result<Value, ClientError>> {
        use std::io::BufRead;
        let mut payload = String::new();
        loop {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) => return None,
                Ok(_) => {}
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::TimedOut
                        || error.kind() == std::io::ErrorKind::WouldBlock
                    {
                        continue;
                    }
                    return Some(Err(ClientError::Io {
                        context: "failed to read event stream",
                        source: error,
                    }));
                }
            }
            if line.starts_with(':') || line.trim().is_empty() {
                if line.trim().is_empty() && !payload.is_empty() {
                    return Some(serde_json::from_str(&payload).map_err(|error| {
                        ClientError::Protocol(format!("invalid event payload: {error}"))
                    }));
                }
                continue;
            }
            if let Some(data) = line.strip_prefix("data:") {
                payload.push_str(data.trim_start());
            }
        }
    }
}

/// Run the action, retrying retryable failures with the hinted delay.
/// Only API errors flagged `retryable` are retried, matching the other SDKs.
/// For mutating calls, put a stable `idempotency_key` in the spec or options
/// so retries of the same logical call deduplicate instead of duplicating.
pub fn with_retry<T>(
    mut action: impl FnMut() -> Result<T, ClientError>,
    attempts: u32,
) -> Result<T, ClientError> {
    if attempts == 0 {
        return Err(ClientError::Protocol(
            "with_retry requires at least one attempt".to_string(),
        ));
    }
    let mut last: Option<ClientError> = None;
    for attempt in 0..attempts {
        match action() {
            Ok(value) => return Ok(value),
            Err(error) => {
                let retryable = matches!(&error, ClientError::Api(api) if api.retryable);
                let delay = match &error {
                    ClientError::Api(api) => api.retry_after_ms,
                    _ => None,
                }
                .unwrap_or_else(|| backoff_ms(attempt));
                last = Some(error);
                if !retryable || attempt + 1 >= attempts {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
        }
    }
    Err(last.expect("retry loop always runs once"))
}

fn backoff_ms(attempt: u32) -> u64 {
    100u64.saturating_mul(1u64 << attempt.min(10)).min(30_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    fn capture(
        body: &str,
    ) -> (
        std::path::PathBuf,
        std::sync::mpsc::Receiver<String>,
        std::thread::JoinHandle<()>,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "enclave-client-resources-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("manager.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let body = body.to_string();
        let (send, recv) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || loop {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 4096];
            let header_end = loop {
                let read = stream.read(&mut buffer).expect("read");
                if read == 0 {
                    break None;
                }
                request.extend_from_slice(&buffer[..read]);
                if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    break Some(end + 4);
                }
            };
            let Some(header_end) = header_end else {
                break;
            };
            let text = String::from_utf8_lossy(&request[..header_end]).into_owned();
            let content_length = text
                .lines()
                .filter_map(|header| header.strip_prefix("Content-Length:"))
                .filter_map(|value| value.trim().parse::<usize>().ok())
                .next()
                .unwrap_or(0);
            while request.len() < header_end + content_length {
                let read = stream.read(&mut buffer).expect("read body");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            if send
                .send(String::from_utf8_lossy(&request).into_owned())
                .is_err()
            {
                break;
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            if stream.write_all(response.as_bytes()).is_err() {
                break;
            }
        });
        (path, recv, handle)
    }

    fn ok(data: &str) -> String {
        format!("{{\"schema_version\":1,\"ok\":true,\"operation_id\":\"op-1\",\"data\":{data}}}")
    }

    fn request_line(raw: &str) -> &str {
        raw.lines().next().unwrap_or("")
    }

    fn request_body(raw: &str) -> &str {
        raw.split("\r\n\r\n").nth(1).unwrap_or("")
    }

    #[test]
    fn resources_hit_their_routes() {
        let (path, requests, _server) = capture(&ok("{}"));
        let client = Client::new(&path);
        client.sandbox("demo").get().expect("sandbox get");
        assert_eq!(
            request_line(&requests.recv().expect("request")),
            "GET /v1/sandboxes/demo HTTP/1.1"
        );
        client
            .sandbox("demo")
            .workspace("app")
            .exec(&["true".to_string()], &serde_json::json!({}))
            .expect("exec");
        assert_eq!(
            request_line(&requests.recv().expect("request")),
            "POST /v1/sandboxes/demo/workspaces/app/exec HTTP/1.1"
        );
        client
            .sandbox("demo")
            .workspace("app")
            .snapshots()
            .delete("snap-1")
            .expect("snapshot delete");
        assert_eq!(
            request_line(&requests.recv().expect("request")),
            "DELETE /v1/sandboxes/demo/workspaces/app/snapshots/snap-1 HTTP/1.1"
        );
        client.operations().get("op-9").expect("operation get");
        assert_eq!(
            request_line(&requests.recv().expect("request")),
            "GET /v1/operations/op-9 HTTP/1.1"
        );
        client
            .sandbox("demo")
            .workspace("app")
            .network_summary()
            .expect("network summary");
        assert_eq!(
            request_line(&requests.recv().expect("request")),
            "GET /v1/sandboxes/demo/workspaces/app/network/summary HTTP/1.1"
        );
        client
            .sandbox("demo")
            .workspace("app")
            .network_log(Some("deny"), 7, 25)
            .expect("network log");
        assert_eq!(
            request_line(&requests.recv().expect("request")),
            "GET /v1/sandboxes/demo/workspaces/app/network/log?since_seq=7&limit=25&verdict=deny HTTP/1.1"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn mutating_routes_send_keys_and_canonical_bodies() {
        let (path, requests, _server) = capture(&ok("{}"));
        let client = Client::new(&path);
        let workspace = client.sandbox("demo").workspace("app");

        workspace.kill_process(4242).expect("kill");
        let raw = requests.recv().expect("request");
        assert_eq!(
            request_line(&raw),
            "POST /v1/sandboxes/demo/workspaces/app/processes/4242/kill HTTP/1.1"
        );
        assert!(raw.contains("Idempotency-Key: "), "kill carries a key");

        workspace.signal_process(4242, "TERM").expect("signal");
        let raw = requests.recv().expect("request");
        assert_eq!(
            request_line(&raw),
            "POST /v1/sandboxes/demo/workspaces/app/processes/4242/signal HTTP/1.1"
        );
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({ "signal": "TERM" })
        );

        workspace.kill_all_processes(1500).expect("kill all");
        let raw = requests.recv().expect("request");
        assert_eq!(
            request_line(&raw),
            "POST /v1/sandboxes/demo/workspaces/app/processes/kill-all HTTP/1.1"
        );
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({ "grace_ms": 1500 })
        );

        workspace.clone_to("copy", Some("snap-1")).expect("clone");
        let raw = requests.recv().expect("request");
        assert_eq!(
            request_line(&raw),
            "POST /v1/sandboxes/demo/workspaces/app/clone HTTP/1.1"
        );
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({ "as": "copy", "from_snapshot": "snap-1" })
        );

        workspace
            .clone_many(
                &["a".to_string(), "b".to_string()],
                &crate::CloneOptions {
                    quiesce: true,
                    keep_partial: true,
                    ..crate::CloneOptions::default()
                },
            )
            .expect("clone many");
        let raw = requests.recv().expect("request");
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({
                "names": ["a", "b"],
                "quiesce": true,
                "keep_partial": true,
            })
        );

        workspace
            .snapshots()
            .upload_chunk("sess", 0, true, b"bytes", Some("snap-9"), false)
            .expect("upload chunk");
        let raw = requests.recv().expect("request");
        assert_eq!(
            request_line(&raw),
            "POST /v1/sandboxes/demo/workspaces/app/snapshots/import-stream?session=sess&offset=0&final=true&replace=false&name=snap-9 HTTP/1.1"
        );
        assert_eq!(request_body(&raw), "bytes");

        workspace.snapshots().create(None).expect("snapshot create");
        let raw = requests.recv().expect("request");
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({})
        );

        client
            .sandbox("demo")
            .ensure(&serde_json::json!({ "idempotency_key": "key-1", "start": true }))
            .expect("ensure");
        let raw = requests.recv().expect("request");
        assert!(raw.contains("Idempotency-Key: key-1"), "explicit key wins");
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({ "start": true }),
            "the key is a header, not a body field"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn shutdown_project_posts_its_spec() {
        let (path, requests, _server) = capture(&ok("{}"));
        let client = Client::new(&path);
        client
            .shutdown_project(&serde_json::json!({ "mode": "pause" }))
            .expect("shutdown");
        let raw = requests.recv().expect("request");
        assert_eq!(request_line(&raw), "POST /v1/project/shutdown HTTP/1.1");
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({ "mode": "pause" })
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn delete_waiting_sends_the_wait_budget() {
        let (path, requests, _server) = capture(&ok("{}"));
        let client = Client::new(&path);
        client
            .sandbox("demo")
            .workspace("app")
            .delete_waiting(500)
            .expect("delete waiting");
        let raw = requests.recv().expect("request");
        assert_eq!(
            request_line(&raw),
            "DELETE /v1/sandboxes/demo/workspaces/app HTTP/1.1"
        );
        assert_eq!(
            serde_json::from_str::<Value>(request_body(&raw)).expect("body"),
            serde_json::json!({ "wait_for_leases_ms": 500 })
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn deletes_return_the_daemon_response_verbatim() {
        let (path, _requests, _server) =
            capture(&ok("{\"changed\":true,\"operation_id\":\"op-9\"}"));
        let client = Client::new(&path);
        let deleted = client.sandbox("demo").delete().expect("delete");
        assert_eq!(deleted["operation_id"], "op-9");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn exec_and_resize_reject_non_object_options() {
        let (path, _requests, _server) = capture(&ok("{}"));
        let client = Client::new(&path);
        let workspace = client.sandbox("demo").workspace("app");
        let error = workspace
            .exec(&["true".to_string()], &serde_json::json!(["nope"]))
            .expect_err("non-object exec options must fail");
        assert!(matches!(error, ClientError::Protocol(_)));
        let error = workspace
            .resize(&serde_json::json!("nope"), true)
            .expect_err("non-object resize limits must fail");
        assert!(matches!(error, ClientError::Protocol(_)));
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn retry_rejects_zero_attempts_and_backoff_saturates() {
        let result: Result<(), ClientError> = with_retry(|| Ok(()), 0);
        assert!(matches!(result, Err(ClientError::Protocol(_))));
        assert_eq!(backoff_ms(0), 100);
        assert_eq!(backoff_ms(1), 200);
        assert_eq!(backoff_ms(100), 30_000);
    }

    #[test]
    fn wait_for_returns_terminal_states_and_times_out() {
        let (path, _requests, _server) = capture(&ok(
            "{\"state\":\"succeeded\",\"phases\":[{\"name\":\"run\"}]}",
        ));
        let client = Client::new(&path);
        let mut progress = 0;
        let operation = client
            .operations()
            .wait_for("op-1", std::time::Duration::from_secs(5), |_| progress += 1)
            .expect("terminal operation");
        assert_eq!(operation["state"], "succeeded");
        assert_eq!(progress, 1, "the first observation fires once");
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));

        let (path, _requests, _server) = capture(&ok("{\"state\":\"running\",\"phases\":[]}"));
        let client = Client::new(&path);
        let error = client
            .operations()
            .wait_for("op-1", std::time::Duration::from_millis(0), |_| {})
            .expect_err("a running operation must time out");
        assert!(matches!(error, ClientError::Protocol(_)));
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn segment_encodes_paths() {
        assert_eq!(segment("demo"), "demo");
        assert_eq!(segment("my app"), "my%20app");
        assert_eq!(segment("a/b?c"), "a%2Fb%3Fc");
    }

    #[test]
    fn events_yield_parsed_payloads() {
        let dir = std::env::temp_dir().join(format!(
            "enclave-client-events-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("manager.sock");
        let listener = UnixListener::bind(&path).expect("bind");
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
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: x\ndata: {\"seq\":1}\n\ndata: {\"seq\":2}\n\n",
                )
                .expect("write");
        });
        let client = Client::new(&path);
        let mut events = client.events(Some(0)).expect("open stream");
        assert_eq!(
            events.next_event().expect("first").expect("parse")["seq"],
            1
        );
        assert_eq!(
            events.next_event().expect("second").expect("parse")["seq"],
            2
        );
        handle.join().expect("server");
        assert!(
            events.next_event().is_none(),
            "a closed stream ends the iterator"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn retry_stops_on_success_and_on_fatal_errors() {
        let mut calls = 0;
        let value = with_retry(
            || {
                calls += 1;
                if calls < 3 {
                    return Err(ClientError::Api(
                        enclave_protocol::ApiError::new(
                            enclave_protocol::ErrorCode::QueueFull,
                            "busy",
                        )
                        .with_retry_after_ms(1),
                    ));
                }
                Ok("done")
            },
            5,
        );
        assert_eq!(value.expect("retried"), "done");
        assert_eq!(calls, 3);
        let mut fatal_calls = 0;
        let result: Result<(), ClientError> = with_retry(
            || {
                fatal_calls += 1;
                Err(ClientError::Api(enclave_protocol::ApiError::new(
                    enclave_protocol::ErrorCode::InvalidArgument,
                    "bad",
                )))
            },
            5,
        );
        assert!(result.is_err());
        assert_eq!(fatal_calls, 1);
    }
}
