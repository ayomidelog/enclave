use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::Reason;
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::peek::{self};
use enclave_netpolicy::url::RequestScheme;

use super::super::enforce::WorkspacePolicy;
use super::super::record::RecordVerdict;

use super::filter::{FilterPump, FilterStream};
use super::transparent::CONNECT_TIMEOUT;
use super::types::{FlowGuard, Intercept, ProxyMode, Shared};
pub(crate) fn intercept_decision(
    tls: Option<&super::super::intercept::TlsInterception>,
    policy: &enclave_netpolicy::policy::Policy,
    hello: &peek::ClientHello,
) -> Intercept {
    let Some(raw) = hello.sni.as_deref() else {
        // No SNI: T3's no-SNI policy already decided; interception
        // cannot attribute what it cannot name.
        return Intercept::Splice;
    };
    if hello.has_ech {
        // The inner host hides behind encryption, so interception
        // could judge nothing anyway. Under outer-sni-only the
        // outer verdict already admitted this flow: splice per the
        // outer name rather than denying what the mode allows. Block
        // mode never reaches here (T3 denies ECH first).
        if policy.tls.ech == enclave_netpolicy::policy::EchMode::OuterSniOnly {
            return Intercept::Splice;
        }
        return Intercept::Deny(Reason::EchBlocked);
    }
    let Ok(sni) = normalize_name(raw) else {
        return Intercept::Splice;
    };
    if !super::super::intercept::TlsInterception::should_intercept(policy, &sni) {
        return Intercept::Splice;
    }
    match tls {
        Some(_) => Intercept::Go(sni),
        None => Intercept::Deny(Reason::EnforcerUnavailable),
    }
}

/// Drive one handshake to completion over a timeout'd socket.
pub(crate) trait HandshakeDrive {
    fn handshaking(&self) -> bool;
    fn pump_io(&mut self, sock: &mut TcpStream) -> std::io::Result<()>;
}

impl HandshakeDrive for rustls::ServerConnection {
    fn handshaking(&self) -> bool {
        self.is_handshaking()
    }

    fn pump_io(&mut self, sock: &mut TcpStream) -> std::io::Result<()> {
        self.complete_io(sock).map(|_| ())
    }
}

impl HandshakeDrive for rustls::ClientConnection {
    fn handshaking(&self) -> bool {
        self.is_handshaking()
    }

    fn pump_io(&mut self, sock: &mut TcpStream) -> std::io::Result<()> {
        self.complete_io(sock).map(|_| ())
    }
}

pub(crate) fn drive_handshake(
    conn: &mut dyn HandshakeDrive,
    sock: &mut TcpStream,
) -> std::io::Result<()> {
    while conn.handshaking() {
        conn.pump_io(sock)?;
    }
    Ok(())
}

/// Whether a handshake I/O error wraps a certificate rejection
/// (rustls preserves the typed error as the payload).
pub(crate) fn is_cert_failure(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|error| {
            matches!(
                error,
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented
            )
        })
}

/// The client leg of an interception: the terminated TLS session.
/// Dropping mid-session skips close_notify (framing already
/// completed, so no peer decision hangs on it).
pub(crate) struct TlsServerStream {
    pub(crate) inner: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
}

impl Read for TlsServerStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsServerStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl FilterStream for TlsServerStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.inner.sock.shutdown(std::net::Shutdown::Both)
    }

    fn shutdown_reset(&self) {
        // No RST inside a TLS session: shut down cleanly.
        let _ = self.inner.sock.shutdown(std::net::Shutdown::Both);
    }

    fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.inner.sock.as_raw_fd()
    }
}

/// The upstream leg of an interception: the originated TLS session.
pub(crate) struct TlsClientStream {
    pub(crate) inner: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
}

impl Read for TlsClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl FilterStream for TlsClientStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.inner.sock.shutdown(std::net::Shutdown::Both)
    }

    fn shutdown_reset(&self) {
        let _ = self.inner.sock.shutdown(std::net::Shutdown::Both);
    }

    fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.inner.sock.as_raw_fd()
    }
}

impl Shared {
    /// Terminate the client's handshake with a leaf for `sni`,
    /// originate a verified upstream leg to the original destination,
    /// and filter the decrypted HTTP per request (T4). Upstream dials
    /// and handshakes run before the client handshake completes, so
    /// failures deny before anything was promised. Any leg failure
    /// denies loudly; nothing here ever splices past URL rules.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn intercept_tls(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        original: SocketAddr,
        sni: &NormalizedName,
        prefix: Vec<u8>,
    ) {
        let owned = self.interception(policy);
        let tls = match owned.as_deref() {
            Some(tls) => tls,
            None => {
                // Unreachable: the decision denies without an issuer.
                // Loud anyway, in case a caller ever skips the decision.
                eprintln!("netd: interception unavailable for {peer}: no issuer");
                return;
            }
        };
        let idle = policy.compiled.policy.tls.resolve_idle_timeout();
        let deny = |proxy: &Self, reason: Reason| {
            proxy.emit(proxy.record(
                policy,
                RecordVerdict::Deny,
                reason,
                None,
                None,
                Some(sni.as_str().to_string()),
                None,
                Some(original),
                peer.ip(),
            ));
            proxy.bump(|stats| stats.proxy_denied += 1);
        };
        // Leaf first: no leaf, no MITM, deny before touching the wire.
        let (chain, key) = match tls.leaf_for(sni.as_str()) {
            Ok(leaf) => leaf,
            Err(error) => {
                eprintln!("netd: leaf issuance for {peer} failed: {error:#}");
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        // Upstream leg before the client leg: dial, then verify.
        let mut upstream = match self.fd.dial(workspace, original, CONNECT_TIMEOUT) {
            Ok(upstream) => upstream,
            Err(error) => {
                eprintln!("netd: intercept dial to {original} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
                return;
            }
        };
        let _ = upstream.set_read_timeout(Some(idle));
        let server_name = match rustls::pki_types::ServerName::try_from(sni.as_str().to_string()) {
            Ok(name) => name,
            Err(_) => {
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        let mut upstream_conn =
            match rustls::ClientConnection::new(Arc::clone(tls.client_config()), server_name) {
                Ok(conn) => conn,
                Err(error) => {
                    eprintln!("netd: upstream config for {peer} failed: {error:?}");
                    deny(self, Reason::UnknownProtocol);
                    return;
                }
            };
        let upstream_handshake_started = Instant::now();
        if let Err(error) = drive_handshake(&mut upstream_conn, &mut upstream) {
            if is_cert_failure(&error) {
                eprintln!("netd: upstream certificate rejected for {peer}: {error}");
                deny(self, Reason::UpstreamCertInvalid);
            } else {
                eprintln!("netd: upstream handshake to {original} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
            }
            return;
        }
        self.observe_handshake(
            workspace,
            ProxyMode::Intercept,
            upstream_handshake_started.elapsed(),
        );
        // Client leg, with the peeked flight fed first.
        let server_config = match tls.server_config(chain, key) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("netd: server config for {peer} failed: {error:#}");
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        let mut client_conn = match rustls::ServerConnection::new(Arc::new(server_config)) {
            Ok(conn) => conn,
            Err(error) => {
                eprintln!("netd: server session for {peer} failed: {error:?}");
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        let mut client = client;
        let _ = client.set_read_timeout(Some(idle));
        if let Err(error) = client_conn.read_tls(&mut &prefix[..]) {
            eprintln!("netd: client flight for {peer} failed: {error}");
            deny(self, Reason::UnknownProtocol);
            return;
        }
        // Process the peeked flight before the first socket read:
        // complete_io reads first, so without this the drive blocks
        // waiting for bytes the client already sent while the client
        // waits for our flight back (both sides time out instead of
        // handshaking). A process failure means the peek and rustls
        // disagree about the flight: deny, never splice.
        if let Err(error) = client_conn.process_new_packets() {
            eprintln!("netd: client flight for {peer} rejected: {error:?}");
            deny(self, Reason::UnknownProtocol);
            return;
        }
        let client_handshake_started = Instant::now();
        if let Err(error) = drive_handshake(&mut client_conn, &mut client) {
            eprintln!("netd: client handshake for {peer} failed: {error}");
            deny(self, Reason::UnknownProtocol);
            return;
        }
        self.observe_handshake(
            workspace,
            ProxyMode::Intercept,
            client_handshake_started.elapsed(),
        );
        let _flow = FlowGuard::register(
            &self.flows,
            &self.flow_ids,
            workspace,
            ProxyMode::Intercept,
            &client,
            &upstream,
        );
        let pump = FilterPump::new(
            Box::new(TlsServerStream {
                inner: rustls::StreamOwned::new(client_conn, client),
            }),
            Box::new(TlsClientStream {
                inner: rustls::StreamOwned::new(upstream_conn, upstream),
            }),
            Vec::new(),
            idle,
        );
        self.filter_loop(pump, policy, peer, original, RequestScheme::Https);
    }
}
