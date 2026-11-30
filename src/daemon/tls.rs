//! Mutually authenticated TLS for the control API.
//!
//! The listener terminates TLS 1.3, verifies a client certificate against a
//! configured CA, maps its common name to a UID, and bridges the decrypted
//! connection to the existing Unix-socket request path. Project roles and the
//! policy engine then apply to that UID exactly as they do for a local caller.
//!
//! After the certificate handshake the relay is byte-transparent in both
//! directions, so ordinary requests, frame streams, events, and
//! connection-bound leases behave as they do on the Unix socket.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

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
        let Some(head) = read_head(&mut tls)? else {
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
    if first.starts_with(b"{") {
        return Ok(Some(first));
    }
    if !looks_like_http(&first) {
        bail!("the TLS transport accepts HTTP or legacy JSON requests");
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
