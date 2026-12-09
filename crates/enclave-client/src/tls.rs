//! TLS 1.3 client transport for a remote daemon.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::ClientError;

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub address: String,
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub server_name: Option<String>,
}

impl TlsOptions {
    pub fn from_env() -> Option<Self> {
        let address = std::env::var("ENCLAVE_TLS_ADDRESS").ok()?;
        if address.trim().is_empty() {
            return None;
        }
        Some(Self {
            address,
            ca: std::env::var_os("ENCLAVE_TLS_CA").map(PathBuf::from),
            cert: std::env::var_os("ENCLAVE_TLS_CERT").map(PathBuf::from),
            key: std::env::var_os("ENCLAVE_TLS_KEY").map(PathBuf::from),
            server_name: std::env::var("ENCLAVE_TLS_SERVER_NAME")
                .ok()
                .filter(|name| !name.is_empty()),
        })
    }
}

pub(crate) enum ClientStream {
    Unix(UnixStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for ClientStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(buffer),
            Self::Tls(stream) => stream.read(buffer),
        }
    }
}

impl ClientStream {
    pub(crate) fn shutdown(mut self) {
        match &mut self {
            Self::Unix(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            Self::Tls(stream) => {
                stream.conn.send_close_notify();
                let StreamOwned { conn, sock } = &mut **stream;
                let _ = conn.write_tls(sock);
                let _ = sock.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(buffer),
            Self::Tls(stream) => stream.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

pub(crate) fn connect(
    options: &TlsOptions,
    read_timeout: Duration,
    write_timeout: Duration,
) -> Result<ClientStream, ClientError> {
    let Some(ca) = options.ca.as_ref() else {
        return Err(ClientError::Protocol(
            "TLS requires a server CA".to_string(),
        ));
    };
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(read_certs(ca)?);
    if added == 0 {
        return Err(ClientError::Protocol(format!(
            "TLS CA {} contains no usable certificates",
            ca.display()
        )));
    }
    // A client certificate is optional: token bearers authenticate per
    // request instead of at the handshake.
    let builder = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots);
    let config = match (options.cert.as_ref(), options.key.as_ref()) {
        (None, None) => builder.with_no_client_auth(),
        (Some(cert), Some(key)) => {
            let certs = read_certs(cert)?;
            let key = read_key(key)?;
            builder.with_client_auth_cert(certs, key).map_err(|error| {
                ClientError::Protocol(format!("invalid TLS client identity: {error}"))
            })?
        }
        _ => {
            return Err(ClientError::Protocol(
                "a TLS client identity needs both a certificate and a key".to_string(),
            ));
        }
    };
    let server_name = options
        .server_name
        .clone()
        .unwrap_or_else(|| default_server_name(&options.address));
    let server_name = ServerName::try_from(server_name.clone())
        .map_err(|_| ClientError::Protocol(format!("invalid TLS server name '{server_name}'")))?;
    let tcp =
        TcpStream::connect(&options.address).map_err(|source| ClientError::ConnectionFailed {
            socket_path: PathBuf::from(&options.address),
            source,
        })?;
    tcp.set_read_timeout(Some(read_timeout))
        .map_err(|source| ClientError::Io {
            context: "failed to set TLS read timeout",
            source,
        })?;
    tcp.set_write_timeout(Some(write_timeout))
        .map_err(|source| ClientError::Io {
            context: "failed to set TLS write timeout",
            source,
        })?;
    tcp.set_nodelay(true).ok();
    let connection = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|error| ClientError::Protocol(format!("failed to start TLS: {error}")))?;
    Ok(ClientStream::Tls(Box::new(StreamOwned::new(
        connection, tcp,
    ))))
}

fn default_server_name(address: &str) -> String {
    address
        .rsplit_once(':')
        .map(|(host, _)| host.trim_matches(['[', ']']))
        .unwrap_or(address)
        .to_string()
}

fn read_certs(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>, ClientError> {
    let reader = BufReader::new(File::open(path).map_err(|source| ClientError::Io {
        context: "failed to open TLS certificate",
        source,
    })?);
    CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| ClientError::Protocol(format!("invalid TLS certificate: {error}")))
}

fn read_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>, ClientError> {
    let reader = BufReader::new(File::open(path).map_err(|source| ClientError::Io {
        context: "failed to open TLS key",
        source,
    })?);
    PrivateKeyDer::from_pem_reader(reader)
        .map_err(|error| ClientError::Protocol(format!("invalid TLS key: {error}")))
}
