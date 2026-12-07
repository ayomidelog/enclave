use super::*;

pub(crate) struct TlsListener {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    principals: Arc<BTreeMap<String, u32>>,
    state_dir: PathBuf,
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
        })
    }

    pub(crate) fn listener(&self) -> &TcpListener {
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
    pub(crate) fn accept(&self, workers: &RequestWorkerPool) -> Result<()> {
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
