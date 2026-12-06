//! TLS for the control API, with client certificates or bearer tokens.
//!
//! The listener terminates TLS 1.3 and bridges the decrypted connection to
//! the existing Unix-socket request path. A peer that offers a client
//! certificate verified against the configured CA is mapped by common name
//! to a UID; a peer that offers none authenticates per request with a
//! bearer token minted by `auth token create`. Project roles and the policy
//! engine then apply to that UID exactly as they do for a local caller.
//!
//! After authentication the relay is byte-transparent in both directions,
//! so ordinary requests, frame streams, events, and connection-bound leases
//! behave as they do on the Unix socket. The peer address and the identity
//! it presented travel to the workers as request headers so audit entries
//! attribute remote calls.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore,
    ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};

use super::workers::RequestWorkerPool;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const RELAY_BUFFER_LIMIT: usize = 256 * 1024;
const RELAY_POLL_MS: i32 = 1_000;
const RELAY_CLOSE_LINGER: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub bind: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Without a client CA the listener is token-only: no peer certificate
    /// can verify, so every connection authenticates with a bearer token.
    pub client_ca: Option<PathBuf>,
    pub principals: BTreeMap<String, u32>,
}

pub(super) struct TlsListener {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    principals: Arc<BTreeMap<String, u32>>,
    state_dir: PathBuf,
}

impl TlsListener {
    pub(super) fn bind(state_dir: &Path, config: &TlsConfig) -> Result<Self> {
        let certs = read_certs(&config.cert)?;
        let key = read_key(&config.key)?;
        let verifier: Arc<dyn ClientCertVerifier> = match config.client_ca.as_ref() {
            Some(path) => {
                let mut roots = RootCertStore::empty();
                let ca = read_certs(path)?;
                let (added, _) = roots.add_parsable_certificates(ca);
                if added == 0 {
                    bail!("TLS client CA contains no usable certificates");
                }
                // Client certificates stay optional so bearer tokens
                // authenticate too: a peer that offers no certificate is
                // asked for one per request instead of being refused the
                // handshake.
                WebPkiClientVerifier::builder(Arc::new(roots))
                    .allow_unauthenticated()
                    .build()
                    .context("failed to build the TLS client certificate verifier")?
            }
            None => {
                if !config.principals.is_empty() {
                    bail!("--tls-principal needs --tls-client-ca: no peer certificate can verify without one");
                }
                Arc::new(TokenOnlyVerifier)
            }
        };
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
            state_dir: state_dir.to_path_buf(),
        })
    }

    pub(super) fn listener(&self) -> &TcpListener {
        &self.listener
    }

    /// Authenticate one connection: a verified client certificate by its
    /// mapped common name, otherwise a bearer token from the request head.
    fn authenticate(
        &self,
        tls: &StreamOwned<ServerConnection, TcpStream>,
        head: &[u8],
    ) -> Result<TlsIdentity> {
        if let Some(cert) = tls.conn.peer_certificates().and_then(|certs| certs.first()) {
            let Some(common_name) = common_name(cert) else {
                return Ok(TlsIdentity::rejected(
                    403,
                    "client certificate has no common name",
                ));
            };
            let Some(uid) = self.principals.get(&common_name).copied() else {
                return Ok(TlsIdentity::rejected(
                    403,
                    format!("client certificate '{common_name}' has no UID mapping"),
                ));
            };
            return Ok(TlsIdentity::authenticated(uid, format!("cn:{common_name}")));
        }
        let head_text = String::from_utf8_lossy(head);
        let Some(bearer) = bearer_token(&head_text) else {
            return Ok(TlsIdentity::rejected(
                401,
                "missing bearer token: offer a client certificate or an Authorization header",
            ));
        };
        let Some(identity) = crate::auth::remote::validate_token(&self.state_dir, &bearer)? else {
            return Ok(TlsIdentity::rejected(401, "invalid bearer token"));
        };
        if let Some(bound) = &identity.project {
            let requested = head_header(&head_text, "enclave-project").unwrap_or("default");
            if requested != bound {
                return Ok(TlsIdentity::rejected(
                    403,
                    format!("token is bound to project '{bound}'"),
                ));
            }
        }
        Ok(TlsIdentity::authenticated(
            identity.uid,
            format!("token:{}", identity.token_id),
        ))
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
        tls.sock.set_read_timeout(Some(REQUEST_TIMEOUT))?;
        tls.sock.set_write_timeout(Some(REQUEST_TIMEOUT))?;
        let Some(head) = read_head(&mut tls)? else {
            return Ok(());
        };
        let (uid, subject) = match self.authenticate(&tls, &head)? {
            TlsIdentity::Authenticated { uid, subject } => (uid, subject),
            TlsIdentity::Rejected { status, message } => {
                let code = if status == 401 {
                    "UNAUTHENTICATED"
                } else {
                    "PROJECT_FORBIDDEN"
                };
                write_http_error(&mut tls, status, code, &message)?;
                return Ok(());
            }
        };
        let Some(head) = inject_attribution(&head, &peer.to_string(), &subject) else {
            write_http_error(
                &mut tls,
                400,
                "BAD_REQUEST",
                "request head has no header terminator",
            )?;
            return Ok(());
        };
        let (worker_side, mut bridge_side) =
            UnixStream::pair().context("failed to create TLS bridge")?;
        bridge_side
            .write_all(&head)
            .context("failed to stage the TLS request head")?;
        bridge_side
            .flush()
            .context("failed to flush the TLS request head")?;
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

/// The verifier for a token-only listener: it never asks for a client
/// certificate, so peers authenticate per request with a bearer token. The
/// refusal arms are unreachable in TLS 1.3, where a client can only send a
/// certificate it was asked for, but they fail closed if that ever changes.
#[derive(Debug)]
struct TokenOnlyVerifier;

impl ClientCertVerifier for TokenOnlyVerifier {
    fn offer_client_auth(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Vec::new()
    }
}

enum TlsIdentity {
    Authenticated { uid: u32, subject: String },
    Rejected { status: u16, message: String },
}

impl TlsIdentity {
    fn authenticated(uid: u32, subject: String) -> Self {
        Self::Authenticated { uid, subject }
    }

    fn rejected(status: u16, message: impl Into<String>) -> Self {
        Self::Rejected {
            status,
            message: message.into(),
        }
    }
}

fn bearer_token(head: &str) -> Option<String> {
    head_header(head, "authorization").and_then(|value| {
        value
            .strip_prefix("Bearer ")
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty())
    })
}

fn head_header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

/// Stamp the peer address and presented identity onto the bridged request.
///
/// The workers attribute audit entries from these headers, so a remote call
/// carries where it came from and what authenticated it.
fn inject_attribution(head: &[u8], peer: &str, subject: &str) -> Option<Vec<u8>> {
    let mut stamped = head.to_vec();
    // Insert before the header terminator, whichever line ending it uses,
    // so the attribution is parsed as headers rather than body. No
    // terminator means a malformed head: refuse it rather than splicing
    // headers into what the bridge would parse as body.
    let at = stamped
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 2)
        .or_else(|| {
            stamped
                .windows(2)
                .position(|window| window == b"\n\n")
                .map(|at| at + 1)
        })?;
    let extra = format!("Enclave-Remote-Addr: {peer}\r\nEnclave-Remote-Subject: {subject}\r\n");
    stamped.splice(at..at, extra.bytes());
    Some(stamped)
}

fn write_http_error(
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
    status: u16,
    code: &str,
    message: &str,
) -> Result<()> {
    let reason = match status {
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Bad Request",
    };
    let body = serde_json::json!({
        "schema_version": 1,
        "ok": false,
        "operation_id": uuid::Uuid::new_v4().to_string(),
        "error": { "code": code, "message": message, "retryable": false },
    })
    .to_string();
    write!(
        tls,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    tls.flush()?;
    Ok(())
}

fn relay(mut tls: StreamOwned<ServerConnection, TcpStream>, mut unix: UnixStream) -> Result<()> {
    tls.sock
        .set_nonblocking(true)
        .context("failed to make the TLS socket nonblocking")?;
    unix.set_nonblocking(true)
        .context("failed to make the TLS bridge nonblocking")?;

    let mut to_unix = Vec::new();
    let mut to_tls = Vec::new();
    let mut tls_eof = false;
    let mut unix_eof = false;
    let mut unix_write_closed = false;
    let mut tls_close_sent = false;
    let mut close_deadline = None;
    let mut read_buffer = vec![0_u8; 64 * 1024];

    loop {
        drain_plaintext(&mut tls.conn, &mut to_unix)?;
        if tls_close_sent {
            to_unix.clear();
        } else {
            write_socket(&mut unix, &mut to_unix)?;
        }
        write_plaintext(&mut tls.conn, &mut to_tls)?;
        flush_tls(&mut tls.conn, &mut tls.sock)?;

        if tls_eof && to_unix.is_empty() && !unix_write_closed {
            let _ = unix.shutdown(std::net::Shutdown::Write);
            unix_write_closed = true;
        }
        if unix_eof && to_tls.is_empty() && !tls_close_sent && !tls_eof {
            tls.conn.send_close_notify();
            tls.sock.set_nonblocking(false).ok();
            while tls.conn.wants_write() {
                if tls.conn.write_tls(&mut tls.sock)? == 0 {
                    break;
                }
            }
            let _ = tls.sock.shutdown(std::net::Shutdown::Write);
            tls.sock.set_nonblocking(true).ok();
            tls_close_sent = true;
            close_deadline = Some(Instant::now() + RELAY_CLOSE_LINGER);
        }
        if tls_eof && unix_eof && to_unix.is_empty() {
            break;
        }
        if close_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break;
        }

        let mut tcp_events = 0;
        if !tls_eof && to_unix.len() < RELAY_BUFFER_LIMIT {
            tcp_events |= libc::POLLIN;
        }
        if tls.conn.wants_write() {
            tcp_events |= libc::POLLOUT;
        }
        let mut unix_events = 0;
        if !unix_eof && to_tls.len() < RELAY_BUFFER_LIMIT {
            unix_events |= libc::POLLIN;
        }
        if !to_unix.is_empty() {
            unix_events |= libc::POLLOUT;
        }
        if tcp_events == 0 && unix_events == 0 {
            break;
        }
        let mut descriptors = [
            libc::pollfd {
                fd: tls.sock.as_raw_fd(),
                events: tcp_events,
                revents: 0,
            },
            libc::pollfd {
                fd: unix.as_raw_fd(),
                events: unix_events,
                revents: 0,
            },
        ];
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 2, RELAY_POLL_MS) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("TLS relay poll failed");
        }
        if result == 0 {
            continue;
        }
        if descriptors[1].revents & libc::POLLIN != 0 {
            match unix.read(&mut read_buffer) {
                Ok(0) => unix_eof = true,
                Ok(read) => to_tls.extend_from_slice(&read_buffer[..read]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error).context("failed to read the TLS bridge"),
            }
        } else if descriptors[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            unix_eof = true;
        }
        if descriptors[1].revents & libc::POLLOUT != 0 {
            write_socket(&mut unix, &mut to_unix)?;
        }

        if !tls_eof && descriptors[0].revents & libc::POLLIN != 0 {
            match tls.conn.read_tls(&mut tls.sock) {
                Ok(0) => tls_eof = true,
                Ok(_) => {
                    if let Err(error) = tls.conn.process_new_packets() {
                        return Err(error).context("TLS relay could not process records");
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error).context("failed to read TLS records"),
            }
        } else if descriptors[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            tls_eof = true;
        }
        if descriptors[0].revents & libc::POLLOUT != 0 || tls.conn.wants_write() {
            flush_tls(&mut tls.conn, &mut tls.sock)?;
        }
    }
    let _ = unix.shutdown(std::net::Shutdown::Both);
    Ok(())
}

fn drain_plaintext(conn: &mut ServerConnection, output: &mut Vec<u8>) -> Result<()> {
    if output.len() >= RELAY_BUFFER_LIMIT {
        return Ok(());
    }
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        match conn.reader().read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                output.extend_from_slice(&buffer[..read]);
                if output.len() >= RELAY_BUFFER_LIMIT {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error).context("failed to read TLS plaintext"),
        }
    }
    Ok(())
}

fn write_plaintext(conn: &mut ServerConnection, input: &mut Vec<u8>) -> Result<()> {
    let mut written = 0;
    while written < input.len() {
        match conn.writer().write(&input[written..]) {
            Ok(0) => break,
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error).context("failed to buffer TLS plaintext"),
        }
    }
    input.drain(..written);
    Ok(())
}

fn flush_tls(conn: &mut ServerConnection, socket: &mut TcpStream) -> Result<()> {
    while conn.wants_write() {
        match conn.write_tls(socket) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error).context("failed to write TLS records"),
        }
    }
    Ok(())
}

fn write_socket(socket: &mut UnixStream, input: &mut Vec<u8>) -> Result<()> {
    let mut written = 0;
    while written < input.len() {
        match socket.write(&input[written..]) {
            Ok(0) => break,
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) =>
            {
                input.clear();
                break;
            }
            Err(error) => return Err(error).context("failed to write the TLS bridge"),
        }
    }
    input.drain(..written);
    Ok(())
}

fn read_head(reader: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let Some(first) = read_line(reader, MAX_HEADER_BYTES)? else {
        return Ok(None);
    };
    if !looks_like_http(&first) {
        bail!("the TLS transport accepts HTTP requests");
    }
    let mut head = first;
    loop {
        let Some(line) = read_line(reader, MAX_HEADER_BYTES)? else {
            bail!("request ended inside the HTTP headers");
        };
        head.extend_from_slice(&line);
        if head.len() > MAX_HEADER_BYTES {
            bail!("request headers are too large");
        }
        if line == b"\r\n" || line == b"\n" {
            return Ok(Some(head));
        }
    }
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

fn read_certs(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>> {
    let reader = BufReader::new(
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
    );
    CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("failed to read certificates from {}", path.display()))
}

fn read_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>> {
    let reader = BufReader::new(
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?,
    );
    PrivateKeyDer::from_pem_reader(reader)
        .with_context(|| format!("failed to read private key from {}", path.display()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribution_inserts_before_the_terminator() {
        let head = b"POST /v1/x HTTP/1.1\r\nHost: h\r\n\r\nbody";
        let stamped = inject_attribution(head, "10.0.0.9", "user").expect("terminated head stamps");
        let text = String::from_utf8(stamped).expect("utf8");
        assert!(text.contains("Enclave-Remote-Addr: 10.0.0.9\r\n"));
        assert!(text.ends_with("body"), "body must stay after the headers");
        let lf = b"POST /v1/x HTTP/1.1\nHost: h\n\nbody";
        let stamped = inject_attribution(lf, "10.0.0.9", "user").expect("LF head stamps");
        assert!(String::from_utf8(stamped).expect("utf8").ends_with("body"));
    }

    #[test]
    fn terminator_less_heads_refuse_instead_of_corrupting() {
        assert!(inject_attribution(b"GET / HTTP/1.1", "10.0.0.9", "user").is_none());
        assert!(inject_attribution(b"", "10.0.0.9", "user").is_none());
    }
}
