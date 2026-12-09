use super::*;

pub(crate) struct TlsListener {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    principals: Arc<BTreeMap<String, u32>>,
    state_dir: PathBuf,
    handshakes: Arc<HandshakeSlots>,
    relays: Arc<std::sync::atomic::AtomicUsize>,
}

/// Hard cap on concurrent relay threads (each holds buffers for the life of
/// a streaming connection). Past it, new connections get a 503 instead of
/// another unbounded thread.
const MAX_CONCURRENT_RELAYS: usize = 256;

/// Bounded count of in-flight handshakes, so slow-loris peers cannot pile
/// unbounded threads onto the daemon: past the cap, new connections are
/// refused at accept instead of queued behind a handshake.
pub(crate) struct HandshakeSlots {
    active: std::sync::Mutex<usize>,
    drained: std::sync::Condvar,
}

const MAX_CONCURRENT_HANDSHAKES: usize = 64;

impl HandshakeSlots {
    fn new() -> Self {
        Self {
            active: std::sync::Mutex::new(0),
            drained: std::sync::Condvar::new(),
        }
    }

    fn try_acquire(&self) -> bool {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if *active >= MAX_CONCURRENT_HANDSHAKES {
            return false;
        }
        *active += 1;
        true
    }

    fn release(&self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.drained.notify_all();
        }
    }

    pub(crate) fn wait_drained(&self, timeout: Duration) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + timeout;
        while *active > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            active = self
                .drained
                .wait_timeout(active, remaining)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

struct HandshakeGuard(Arc<HandshakeSlots>);

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl TlsListener {
    pub(crate) fn bind(state_dir: &Path, config: &TlsConfig) -> Result<Self> {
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
            handshakes: Arc::new(HandshakeSlots::new()),
            relays: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    pub(crate) fn listener(&self) -> &TcpListener {
        &self.listener
    }

    /// Authenticate one connection: a verified client certificate by its
    /// mapped common name, otherwise a bearer token from the request head.
    fn authenticate(
        state_dir: &Path,
        principals: &BTreeMap<String, u32>,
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
            let Some(uid) = principals.get(&common_name).copied() else {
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
        let Some(identity) = crate::auth::remote::validate_token(state_dir, &bearer)? else {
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

    /// Accept one connection and hand its handshake to a bounded worker.
    ///
    /// The handshake (up to HANDSHAKE_TIMEOUT of peer-controlled stalls)
    /// must not run on the serve loop: one slow peer would starve the Unix
    /// socket for every local caller. A slot-capped thread per connection
    /// completes the handshake, authenticates the head, submits the bridged
    /// request, and spawns the relay; the accept loop returns immediately.
    pub(crate) fn accept(&self, workers: &Arc<RequestWorkerPool>) -> Result<()> {
        // Nonblocking listener: WouldBlock just means "no connection yet"
        // (the serve loop polls accept), not a failure to report.
        let (tcp, peer) = match self.listener.accept() {
            Ok(pair) => pair,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if !self.handshakes.try_acquire() {
            tracing::warn!(
                client = %peer,
                "refusing TLS connection: too many concurrent handshakes"
            );
            return Ok(());
        }
        let guard = HandshakeGuard(Arc::clone(&self.handshakes));
        let config = Arc::clone(&self.config);
        let state_dir = self.state_dir.clone();
        let principals = Arc::clone(&self.principals);
        let workers = Arc::clone(workers);
        let relays = Arc::clone(&self.relays);
        std::thread::Builder::new()
            .name("enclave-tls-handshake".to_string())
            .spawn(move || {
                let _guard = guard;
                if let Err(error) = handshake_and_submit(
                    &config,
                    &state_dir,
                    &principals,
                    &workers,
                    &relays,
                    tcp,
                    peer,
                ) {
                    tracing::warn!("TLS connection from {peer} failed: {error:#}");
                }
            })
            .context("failed to spawn the TLS handshake")?;
        Ok(())
    }

    /// Wait (bounded) for in-flight handshakes to finish at shutdown, so the
    /// worker pool can be unwrapped and joined.
    pub(crate) fn wait_handshakes_drained(&self, timeout: Duration) {
        self.handshakes.wait_drained(timeout);
    }
}

/// Complete one connection's handshake, authenticate its head, bridge it to
/// a worker, and spawn its relay. Runs on a slot-bounded thread.
#[allow(clippy::too_many_arguments)]
fn handshake_and_submit(
    config: &Arc<ServerConfig>,
    state_dir: &Path,
    principals: &Arc<BTreeMap<String, u32>>,
    workers: &RequestWorkerPool,
    relays: &Arc<std::sync::atomic::AtomicUsize>,
    tcp: TcpStream,
    peer: std::net::SocketAddr,
) -> Result<()> {
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut tls = StreamOwned::new(
        ServerConnection::new(Arc::clone(config))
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
    let (uid, subject) = match TlsListener::authenticate(state_dir, principals, &tls, &head)? {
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
    if relays.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= MAX_CONCURRENT_RELAYS {
        relays.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        write_http_error(
            &mut tls,
            503,
            "SERVICE_UNAVAILABLE",
            "too many concurrent TLS connections",
        )?;
        return Ok(());
    }
    let (worker_side, mut bridge_side) =
        UnixStream::pair().context("failed to create TLS bridge")?;
    bridge_side
        .write_all(&head)
        .context("failed to stage the TLS request head")?;
    bridge_side
        .flush()
        .context("failed to flush the TLS request head")?;
    if let Err(error) = workers.submit_with_peer_uid(worker_side, uid) {
        relays.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err(error);
    }
    let relays = Arc::clone(relays);
    let relays_err = Arc::clone(&relays);
    let spawned = std::thread::Builder::new()
        .name("enclave-tls-relay".to_string())
        .spawn(move || {
            let _relay_slot = RelaySlot(relays);
            if let Err(error) = relay(tls, bridge_side) {
                tracing::warn!(
                    client = %peer,
                    uid,
                    "TLS control connection ended: {error:#}"
                );
            }
        });
    if let Err(error) = spawned {
        relays_err.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err(error).context("failed to spawn the TLS relay");
    }
    Ok(())
}

struct RelaySlot(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for RelaySlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}
