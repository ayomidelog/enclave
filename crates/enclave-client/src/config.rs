use super::*;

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
    /// Defaults for `socket_path`: 60s timeouts, 16 MiB ceiling, no project or auth.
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
