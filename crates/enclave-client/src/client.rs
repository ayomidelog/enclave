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
}
