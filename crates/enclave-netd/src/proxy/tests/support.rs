use super::*;

pub(crate) fn issuer_paths(dir: &Path, hosts: &[&str]) -> (PathBuf, PathBuf) {
    enclave_ca::ensure_ca(dir).expect("ca");
    let hosts: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
    enclave_ca::refresh_issuer(dir, &hosts).expect("issuer");
    (
        enclave_ca::issuer_cert_path(dir),
        enclave_ca::issuer_key_path(dir),
    )
}

pub(crate) fn raw_rule(id: &str, action: RuleAction, domains: &[&str], cidrs: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action,
        domains: domains.iter().map(ToString::to_string).collect(),
        urls: Vec::new(),
        cidrs: cidrs.iter().map(ToString::to_string).collect(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

pub(crate) fn policy(
    default: DefaultAction,
    rules: Vec<RawRule>,
) -> enclave_netpolicy::policy::Policy {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(default),
            rules,
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: Default::default(),
        },
    );
    compile(
        RawPolicyBundle {
            layers,
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Sni,
            dns: DnsPolicy::default(),
            response: Default::default(),
            quic: Default::default(),
            tls: Default::default(),
        },
        AdminFlags::default(),
    )
    .expect("test policy compiles")
    .policy
}

pub(crate) fn tls(sni: Option<&str>) -> Peeked {
    Peeked::Tls(enclave_netpolicy::peek::ClientHello {
        sni: sni.map(str::to_string),
        alpn: Vec::new(),
        has_ech: false,
    })
}

pub(crate) fn http(host: Option<&str>) -> Peeked {
    Peeked::Http(enclave_netpolicy::peek::HttpRequestLine {
        method: "GET".to_string(),
        target: "/".to_string(),
        host: host.map(str::to_string),
    })
}

pub(crate) fn dst(ip: &str) -> SocketAddr {
    format!("{ip}:443").parse().unwrap()
}

pub(crate) fn test_proxy() -> (Shared, mpsc::Receiver<DecisionRecord>) {
    use crate::enforce::{Enforcer, InsertClient, PendingInserts};
    let (send, records) = mpsc::sync_channel(64);
    let policies = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(Mutex::new(ForwarderStats::default()));
    let observed = Arc::new(ObservedTable::new());
    let snapshots = Arc::new(enclave_netpolicy::lists::SnapshotStore::new());
    let (writer, _reader) = std::os::unix::net::UnixStream::pair().expect("pair");
    let pending: PendingInserts = Arc::new(Mutex::new(HashMap::new()));
    let enforcer = Arc::new(Enforcer::new(
        Arc::clone(&policies),
        InsertClient::new(Arc::new(Mutex::new(writer)), pending),
        send.clone(),
        Arc::clone(&stats),
        Arc::clone(&observed),
        Arc::clone(&snapshots),
    ));
    let proxy = Proxy::new(
        policies,
        send,
        stats,
        observed,
        Arc::new(AtomicBool::new(false)),
        snapshots,
        std::env::temp_dir(),
        crate::fdpass::FdClient::new(std::env::temp_dir().join("no-fd.sock")),
        enforcer,
        Arc::new(Vec::new()),
    );
    (proxy.shared(), records)
}

pub(crate) fn workspace_policy() -> Arc<WorkspacePolicy> {
    workspace_policy_with(Vec::new())
}

pub(crate) fn workspace_policy_with(rules: Vec<RawRule>) -> Arc<WorkspacePolicy> {
    let compiled = compile(
        RawPolicyBundle {
            layers: BTreeMap::from([(
                Layer::Workspace,
                enclave_netpolicy::policy::RawLayerDocument {
                    default: Some(DefaultAction::Deny),
                    rules,
                    lists: Vec::new(),
                    profiles: Vec::new(),
                    ceiling: None,
                    ingress: Default::default(),
                },
            )]),
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Url,
            dns: DnsPolicy::default(),
            response: Default::default(),
            quic: Default::default(),
            tls: Default::default(),
        },
        AdminFlags::default(),
    )
    .expect("compiles");
    let url_scoped = compiled.policy.url_projection();
    Arc::new(WorkspacePolicy {
        generation: 1,
        workspace_name: "app".to_string(),
        compiled,
        url_scoped,
        ipv6_egress: false,
        host_local_allowed: true,
        doh: None,
        ca_dir: None,
    })
}

/// A connected loopback TCP pair (timeouts fail tests fast, never hang).
pub(crate) fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let peer = TcpStream::connect(addr).expect("connect");
    let (local, _) = listener.accept().expect("accept");
    local
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    (local, peer)
}

pub(crate) fn filter_head(method: &str, target: &str, host: Option<&str>) -> peek::HttpHead {
    peek::HttpHead {
        method: method.to_string(),
        target: target.to_string(),
        host: host.map(str::to_string),
        content_length: None,
        chunked: false,
        connection_close: false,
        upgrade: None,
    }
}

pub(crate) fn pump_with_stub(
    scripts: Vec<Vec<u8>>,
) -> (FilterPump, TcpStream, std::thread::JoinHandle<Vec<u8>>) {
    let (client_side, test) = tcp_pair();
    let (upstream_side, stub_end) = tcp_pair();
    let seen = std::thread::spawn(move || {
        let mut stub = stub_end;
        let mut seen = Vec::new();
        let mut chunk = vec![0u8; 4096];
        // Answer each request head as it arrives, however TCP
        // segments the stream: waiting for all heads first would
        // deadlock against the pump's framed reads.
        let mut answered = 0usize;
        loop {
            let heads = seen
                .windows(4)
                .filter(|window| *window == b"\r\n\r\n")
                .count();
            while answered < heads.min(scripts.len()) {
                let _ = stub.write_all(&scripts[answered]);
                answered += 1;
            }
            if answered >= scripts.len() {
                break;
            }
            match stub.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => seen.extend_from_slice(&chunk[..n]),
            }
        }
        seen
    });
    let pump = FilterPump::new(
        Box::new(client_side),
        Box::new(upstream_side),
        Vec::new(),
        Duration::from_secs(5),
    )
    .expect("test pump constructor");
    (pump, test, seen)
}

pub(crate) fn read_all(test: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
        match test.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    out
}

/// A rustls client config trusting exactly `roots_pem`.
pub(crate) fn test_client_config(roots_pem: &str) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    let mut cursor = std::io::BufReader::new(roots_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<_, _>>()
        .expect("roots parse");
    roots.add_parsable_certificates(certs);
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// A rustls server config presenting `leaf_pem`/`key_pem`.
pub(crate) fn test_server_config(leaf_pem: &str, key_pem: &str) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cert_cursor = std::io::BufReader::new(leaf_pem.as_bytes());
    let chain: Vec<_> = rustls_pemfile::certs(&mut cert_cursor)
        .collect::<Result<_, _>>()
        .expect("chain parses");
    let mut key_cursor = std::io::BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_cursor)
        .expect("key parses")
        .expect("key present");
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("single cert"),
    )
}

pub(crate) fn drive_client_handshake(
    mut conn: rustls::ClientConnection,
    mut sock: TcpStream,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).expect("client handshake");
    }
    rustls::StreamOwned::new(conn, sock)
}

pub(crate) fn drive_server_handshake(
    mut conn: rustls::ServerConnection,
    mut sock: TcpStream,
) -> rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).expect("server handshake");
    }
    rustls::StreamOwned::new(conn, sock)
}
