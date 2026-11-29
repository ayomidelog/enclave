//! Mutually authenticated TLS for the control API.
//!
//! The listener terminates TLS 1.3, verifies a client certificate against a
//! configured CA, maps its common name to a UID, and hands the decrypted request
//! to the existing Unix-socket request path. The project roles and policy engine
//! then apply to that UID exactly as they do for a local caller.
//!
//! This transport carries one request per connection. Frame streams and server
//! sent events are Unix-socket only for now; they are rejected with a clear
//! capability error rather than left half-forwarded.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

use super::workers::RequestWorkerPool;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub bind: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca: PathBuf,
    pub principals: BTreeMap<String, u32>,
}

pub(super) struct TlsListener {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    principals: Arc<BTreeMap<String, u32>>,
}

impl TlsListener {
    pub(super) fn bind(config: &TlsConfig) -> Result<Self> {
        if config.principals.is_empty() {
            bail!("TLS requires at least one --tls-principal CN=UID mapping");
        }
        let certs = read_certs(&config.cert)?;
        let key = read_key(&config.key)?;
        let mut roots = RootCertStore::empty();
        let ca = read_certs(&config.client_ca)?;
        let (added, _) = roots.add_parsable_certificates(ca);
        if added == 0 {
            bail!("TLS client CA contains no usable certificates");
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .context("failed to build the TLS client certificate verifier")?;
        let server = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .context("invalid TLS server certificate or key")?;
        let listener = TcpListener::bind(&config.bind)
            .with_context(|| format!("failed to bind TLS listener {}", config.bind))?;
        listener
            .set_nonblocking(true)
            .context("failed to make the TLS listener nonblocking")?;
        Ok(Self {
            listener,
            config: Arc::new(server),
            principals: Arc::new(config.principals.clone()),
        })
    }

    pub(super) fn listener(&self) -> &TcpListener {
        &self.listener
    }

    /// Accept one connection, complete the handshake, and start its relay.
    pub(super) fn accept(&self, workers: &RequestWorkerPool) -> Result<()> {
        let (tcp, peer) = self.listener.accept()?;
        tcp.set_nodelay(true).ok();
        tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
        tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
        let mut tls = StreamOwned::new(
            ServerConnection::new(Arc::clone(&self.config))
                .context("failed to create the TLS server connection")?,
            tcp,
        );
        while tls.conn.is_handshaking() {
            let StreamOwned { conn, sock } = &mut tls;
            conn.complete_io(sock)
                .with_context(|| format!("TLS handshake with {} failed", peer))?;
        }
        let common_name = tls
            .conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .and_then(|cert| common_name(cert))
            .ok_or_else(|| anyhow::anyhow!("client certificate has no common name"))?;
        let uid = *self.principals.get(&common_name).ok_or_else(|| {
            anyhow::anyhow!("client certificate '{common_name}' has no UID mapping")
        })?;
        tls.sock.set_read_timeout(Some(REQUEST_TIMEOUT))?;
        tls.sock.set_write_timeout(Some(REQUEST_TIMEOUT))?;
        let (worker_side, bridge_side) =
            UnixStream::pair().context("failed to create TLS bridge")?;
        workers.submit_with_peer_uid(worker_side, uid)?;
        std::thread::Builder::new()
            .name("enclave-tls-relay".to_string())
            .spawn(move || {
                if let Err(error) = relay(tls, bridge_side) {
                    tracing::warn!(
                        client = %peer,
                        uid,
                        "TLS control connection ended: {error:#}"
                    );
                }
            })
            .context("failed to spawn the TLS relay")?;
        Ok(())
    }
}

fn relay(mut tls: StreamOwned<ServerConnection, TcpStream>, mut unix: UnixStream) -> Result<()> {
    let request = match read_request(&mut tls) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(RelayError::Unsupported(message)) => {
            write_unsupported(&mut tls, &message)?;
            return Ok(());
        }
        Err(RelayError::Failed(error)) => return Err(error),
    };
    unix.write_all(&request)
        .context("failed to write the decrypted request")?;
    unix.flush()
        .context("failed to flush the decrypted request")?;
    io::copy(&mut unix, &mut tls).context("failed to return the daemon response")?;
    tls.flush().context("failed to flush the TLS response")?;
    tls.conn.send_close_notify();
    let StreamOwned { conn, sock } = &mut tls;
    let _ = conn.write_tls(sock);
    let _ = sock.shutdown(std::net::Shutdown::Write);
    Ok(())
}

enum RelayError {
    Unsupported(String),
    Failed(anyhow::Error),
}

impl From<io::Error> for RelayError {
    fn from(error: io::Error) -> Self {
        Self::Failed(error.into())
    }
}

impl From<anyhow::Error> for RelayError {
    fn from(error: anyhow::Error) -> Self {
        Self::Failed(error)
    }
}

fn read_request(reader: &mut impl Read) -> Result<Option<Vec<u8>>, RelayError> {
    let Some(first) = read_line(reader, MAX_HEADER_BYTES)? else {
        return Ok(None);
    };
    if first.starts_with(b"{") {
        return Ok(Some(first));
    }
    if !looks_like_http(&first) {
        return Err(RelayError::Unsupported(
            "the TLS transport accepts HTTP or legacy JSON requests".to_string(),
        ));
    }
    let mut request = first.clone();
    let mut headers = Vec::new();
    let mut header_bytes = first.len();
    loop {
        let Some(line) = read_line(reader, MAX_HEADER_BYTES)? else {
            return Err(anyhow::anyhow!("request ended inside the HTTP headers").into());
        };
        header_bytes += line.len();
        if header_bytes > MAX_HEADER_BYTES {
            return Err(anyhow::anyhow!("request headers are too large").into());
        }
        request.extend_from_slice(&line);
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        headers.push(line);
    }

    let text = String::from_utf8_lossy(&first);
    let mut words = text.split_whitespace();
    let method = words.next().unwrap_or_default();
    let target = words.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or(target);
    if headers.iter().any(|line| {
        let text = String::from_utf8_lossy(line);
        text.split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
    }) {
        return Err(RelayError::Unsupported(
            "frame upgrades are not available over the TLS transport".to_string(),
        ));
    }
    if path == "/v1/events" || path.ends_with("/stream") || path.contains("/stream?") {
        return Err(RelayError::Unsupported(
            "streaming responses are not available over the TLS transport".to_string(),
        ));
    }
    if headers.iter().any(|line| {
        let text = String::from_utf8_lossy(line);
        text.split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    }) {
        return Err(RelayError::Unsupported(
            "chunked request bodies are not available over the TLS transport".to_string(),
        ));
    }

    let content_length = headers
        .iter()
        .filter_map(|line| {
            let text = String::from_utf8_lossy(line);
            let (name, value) = text.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .next()
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err(RelayError::Unsupported(
            "request body exceeds the TLS transport limit".to_string(),
        ));
    }
    let start = request.len();
    request.resize(start + content_length, 0);
    reader.read_exact(&mut request[start..])?;
    if method == "POST" && path == "/v1/leases" {
        let bound = serde_json::from_slice::<serde_json::Value>(&request[start..])
            .ok()
            .is_some_and(|body| {
                body.get("bind").and_then(serde_json::Value::as_bool) == Some(true)
                    || body
                        .get("connection_bound")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
            });
        if bound {
            return Err(RelayError::Unsupported(
                "connection-bound leases are not available over the TLS transport".to_string(),
            ));
        }
    }
    Ok(Some(request))
}

fn read_line(reader: &mut impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        match reader.read(&mut byte)? {
            0 if line.is_empty() => return Ok(None),
            0 => return Ok(Some(line)),
            _ => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    return Ok(Some(line));
                }
                if line.len() > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request line is too large",
                    ));
                }
            }
        }
    }
}

fn looks_like_http(line: &[u8]) -> bool {
    line.starts_with(b"GET ")
        || line.starts_with(b"POST ")
        || line.starts_with(b"PUT ")
        || line.starts_with(b"DELETE ")
        || line.starts_with(b"HEAD ")
}

fn write_unsupported(
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
    message: &str,
) -> Result<()> {
    let body = serde_json::json!({
        "schema_version": 1,
        "ok": false,
        "operation_id": uuid::Uuid::new_v4().to_string(),
        "error": {
            "code": "UNSUPPORTED_CAPABILITY",
            "message": message,
            "retryable": false
        }
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tls.write_all(response.as_bytes())
        .context("failed to write the TLS capability error")?;
    tls.flush()
        .context("failed to flush the TLS capability error")?;
    tls.conn.send_close_notify();
    let StreamOwned { conn, sock } = &mut *tls;
    let _ = conn.write_tls(sock);
    let _ = sock.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn read_certs(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
    );
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to read certificates from {}", path.display()))
}

fn read_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
    );
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("failed to read private key from {}", path.display()))?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", path.display()))
}

fn common_name(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    let name = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .map(str::to_string);
    name
}
