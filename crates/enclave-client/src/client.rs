use super::*;

#[derive(Debug, Clone)]
pub struct Client {
    pub(crate) config: ClientConfig,
}

/// A fresh idempotency key for one mutating call. Pass it back explicitly to
/// make retries of the same logical call deduplicate.
pub fn new_idempotency_key() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Client {
    /// Connect over `socket_path` with default timeouts.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            config: ClientConfig::new(socket_path),
        }
    }

    /// Connect with zero configuration: `ENCLAVE_SOCKET`, then the nearest
    /// `enclave.toml`, then the built-in default. The project comes from
    /// `ENCLAVE_PROJECT` or the connection file.
    pub fn connect() -> Result<Self, ClientError> {
        let socket =
            crate::connection_file::default_socket_path().map_err(ClientError::Protocol)?;
        let mut client = Self::new(socket);
        if client.config.project.is_none() {
            client.config.project = crate::connection_file::read_connection_file()
                .map_err(ClientError::Protocol)?
                .and_then(|file| file.project);
        }
        Ok(client)
    }

    /// Use a fully-specified `ClientConfig`.
    pub fn with_config(config: ClientConfig) -> Self {
        Self { config }
    }

    /// Scope requests to a project namespace.
    pub fn with_project(&self, project: impl Into<String>) -> Self {
        let mut config = self.config.clone();
        config.project = Some(project.into());
        Self { config }
    }

    /// Identify this client in daemon logs and audit entries.
    pub fn with_client_name(&self, client_name: impl Into<String>) -> Self {
        let mut config = self.config.clone();
        config.client_name = client_name.into();
        Self { config }
    }

    /// Authenticate with a bearer token instead of peer credentials.
    pub fn with_token(&self, token: impl Into<String>) -> Self {
        let mut config = self.config.clone();
        config.token = Some(token.into());
        Self { config }
    }

    /// Reach the daemon over TLS instead of the Unix socket.
    pub fn with_tls(&self, tls: TlsOptions) -> Self {
        let mut config = self.config.clone();
        config.tls = Some(tls);
        Self { config }
    }

    /// Authorization header line for hand-rolled requests (stream upgrades,
    /// bound-lease acquire) that bypass `send()`'s own header assembly.
    pub(crate) fn authorization_header(&self) -> String {
        self.config
            .token
            .as_deref()
            .map(|token| format!("Authorization: Bearer {token}\r\n"))
            .unwrap_or_default()
    }

    pub(crate) fn project_header(&self) -> String {
        self.config
            .project
            .as_deref()
            .map(|project| format!("{PROJECT_HEADER}: {project}\r\n"))
            .unwrap_or_default()
    }

    /// The socket (or TLS endpoint) this client dials.
    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    /// GET `path` and decode the envelope data.
    pub fn get(&self, path: &str) -> Result<Value, ClientError> {
        self.request(Method::Get, path, None, None)
    }

    /// Block until the daemon answers, or `timeout` elapses.
    pub fn wait_ready(&self, timeout: Duration) -> Result<(), ClientError> {
        let started = std::time::Instant::now();
        loop {
            match self.get("/v1/daemon/wait-ready?timeout_ms=1000") {
                Ok(_) => return Ok(()),
                Err(error) if error.code() == Some(enclave_protocol::ErrorCode::DaemonDraining) => {
                    return Err(error)
                }
                Err(error)
                    if error.is_unreachable()
                        || error.code() == Some(enclave_protocol::ErrorCode::OperationTimeout) => {}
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

    /// POST an optional JSON body and decode the envelope data.
    pub fn post(&self, path: &str, body: Option<&Value>) -> Result<Value, ClientError> {
        self.request(Method::Post, path, body, None)
    }

    /// PUT an optional JSON body and decode the envelope data.
    pub fn put(&self, path: &str, body: Option<&Value>) -> Result<Value, ClientError> {
        self.request(Method::Put, path, body, None)
    }

    /// DELETE `path` and decode the envelope data.
    pub fn delete(&self, path: &str) -> Result<Value, ClientError> {
        self.request(Method::Delete, path, None, None)
    }

    /// GET `path` and return the raw response body.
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

    /// POST raw bytes and decode the envelope data.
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

    /// GET `path` and return the body as text.
    pub fn get_text(&self, path: &str) -> Result<String, ClientError> {
        let response = self.send(Method::Get, path, &[], "text/plain", None, None)?;
        if !(200..300).contains(&response.status) {
            return Err(api_error(response));
        }
        String::from_utf8(response.body)
            .map_err(|error| ClientError::Protocol(format!("response is not UTF-8: {error}")))
    }
}
