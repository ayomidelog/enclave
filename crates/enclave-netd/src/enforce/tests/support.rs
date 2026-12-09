use super::*;

pub(crate) fn allow_rule(id: &str, domains: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: Action::Allow,
        domains: domains.iter().map(ToString::to_string).collect(),
        urls: Vec::new(),
        cidrs: Vec::new(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        enforcement: None,
        comment: None,
        expires_at: None,
        labels: BTreeMap::new(),
    }
}

pub(crate) fn deny_rule(id: &str, domains: &[&str]) -> RawRule {
    let mut rule = allow_rule(id, domains);
    rule.action = Action::Deny;
    rule
}

pub(crate) fn allow_cidrs(id: &str, domains: &[&str], cidrs: &[&str]) -> RawRule {
    let mut rule = allow_rule(id, domains);
    rule.cidrs = cidrs.iter().map(ToString::to_string).collect();
    rule
}

pub(crate) fn bundle(
    mode: Mode,
    default: DefaultAction,
    rules: Vec<RawRule>,
    dns: DnsPolicy,
) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(default),
            rules,
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    RawPolicyBundle {
        layers,
        mode,
        enforcement: enclave_netpolicy::rule::EnforcementLevel::Ip,
        dns,
        response: enclave_netpolicy::policy::ResponsePolicy::default(),
        quic: enclave_netpolicy::policy::QuicPolicy::default(),
        tls: enclave_netpolicy::policy::TlsPolicy::default(),
    }
}

pub(crate) fn workspace_policy(bundle: RawPolicyBundle, generation: u64) -> Arc<WorkspacePolicy> {
    workspace_policy_doh(bundle, generation, None)
}

pub(crate) fn workspace_policy_doh(
    bundle: RawPolicyBundle,
    generation: u64,
    doh: Option<String>,
) -> Arc<WorkspacePolicy> {
    let compiled = compile(bundle, AdminFlags::default()).expect("test bundle compiles");
    let url_scoped = compiled.policy.url_projection();
    Arc::new(WorkspacePolicy {
        generation,
        workspace_name: "app".to_string(),
        compiled,
        url_scoped,
        ipv6_egress: false,
        host_local_allowed: false,
        doh,
        ca_dir: None,
    })
}

pub(crate) fn workspace_policy_v6(
    bundle: RawPolicyBundle,
    generation: u64,
) -> Arc<WorkspacePolicy> {
    let base = workspace_policy(bundle, generation);
    Arc::new(WorkspacePolicy {
        generation: base.generation,
        workspace_name: base.workspace_name.clone(),
        compiled: base.compiled.clone(),
        url_scoped: base.url_scoped.clone(),
        ipv6_egress: true,
        host_local_allowed: base.host_local_allowed,
        doh: base.doh.clone(),
        ca_dir: base.ca_dir.clone(),
    })
}

/// A fake daemon: admits or refuses every insertion, recording requests.
pub(crate) struct FakeDaemon {
    pub(crate) requests: mpsc::Receiver<NetdToDaemon>,
    _thread: std::thread::JoinHandle<()>,
}

fn fake_daemon_split(admit_addrs: bool, admit_doh: bool) -> (UnixStream, FakeDaemon) {
    let (client, server) = UnixStream::pair().expect("socketpair");
    let (send, requests) = mpsc::sync_channel(32);
    let thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(server.try_clone().expect("clone"));
        let mut writer = server;
        while let Ok(Some(line)) = read_line(&mut reader) {
            let Ok(parsed) = serde_json::from_str::<NetdToDaemon>(&line) else {
                continue;
            };
            let (id, admit) = match &parsed {
                NetdToDaemon::InsertAddrs { id, .. } => (*id, admit_addrs),
                NetdToDaemon::InsertDoh { id, .. } => (*id, admit_doh),
                _ => continue,
            };
            let _ = send.send(parsed);
            let _ = send_line(
                &mut writer,
                &DaemonToNetd::InsertResult {
                    id,
                    admitted: admit,
                    reason: if admit {
                        None
                    } else {
                        Some("test refuses".to_string())
                    },
                },
            );
        }
    });
    (
        client,
        FakeDaemon {
            requests,
            _thread: thread,
        },
    )
}

pub(crate) struct Harness {
    pub(crate) enforcer: Enforcer,
    records: mpsc::Receiver<DecisionRecord>,
    pub(crate) upstream_queries: mpsc::Receiver<Vec<u8>>,
    _upstream: std::thread::JoinHandle<()>,
    pub(crate) daemon: FakeDaemon,
    pub(crate) upstreams: Vec<SocketAddr>,
    pub(crate) policy: Arc<WorkspacePolicy>,
}

/// Scripted upstream: answers every query with `answers` appended to
/// the echoed question, recording what it received.
pub(crate) fn harness(
    bundle: RawPolicyBundle,
    generation: u64,
    answers: Vec<Vec<u8>>,
    admit: bool,
) -> Harness {
    harness_with(bundle, generation, answers, Vec::new(), 0, (admit, admit))
}

pub(crate) fn harness_split(
    bundle: RawPolicyBundle,
    generation: u64,
    answers: Vec<Vec<u8>>,
    admit_addrs: bool,
    admit_doh: bool,
) -> Harness {
    harness_with(
        bundle,
        generation,
        answers,
        Vec::new(),
        0,
        (admit_addrs, admit_doh),
    )
}

pub(crate) fn harness_with(
    bundle: RawPolicyBundle,
    generation: u64,
    answers: Vec<Vec<u8>>,
    authority: Vec<Vec<u8>>,
    rcode: u8,
    admit: (bool, bool),
) -> Harness {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_addr = socket.local_addr().expect("upstream addr");
    let (query_send, upstream_queries) = mpsc::sync_channel(32);
    let upstream = std::thread::spawn(move || {
        let mut buffer = vec![0u8; 4096];
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
            let _ = query_send.send(buffer[..length].to_vec());
            let mut response = Vec::from(&buffer[..length]);
            response[2] = 0x81;
            response[3] = 0x80 | (rcode & 0x0f);
            response[7] = answers.len() as u8;
            response[9] = authority.len() as u8;
            for record in answers.iter().chain(authority.iter()) {
                response.extend_from_slice(record);
            }
            let _ = socket.send_to(&response, peer);
        }
    });

    let policy = workspace_policy(bundle, generation);
    let mut table = HashMap::new();
    table.insert(WORKSPACE.parse().unwrap(), Arc::clone(&policy));
    let policies: PolicyTable = Arc::new(Mutex::new(table));
    let (client, daemon) = fake_daemon_split(admit.0, admit.1);
    let pending: PendingInserts = Arc::new(Mutex::new(HashMap::new()));
    // A shim op thread routes the fake daemon's replies into the
    // pending map, the way the real op thread routes InsertResult.
    let pending_route = Arc::clone(&pending);
    let reader = client.try_clone().expect("clone client");
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        while let Ok(Some(line)) = read_line(&mut reader) {
            if let Ok(DaemonToNetd::InsertResult { id, admitted, .. }) =
                serde_json::from_str::<DaemonToNetd>(&line)
            {
                complete_insert(&pending_route, id, admitted);
            }
        }
    });
    let inserts = InsertClient::new(Arc::new(Mutex::new(client)), pending);
    let (records_send, records) = mpsc::sync_channel(32);
    let enforcer = Enforcer::new(
        policies,
        inserts,
        records_send,
        Arc::new(Mutex::new(ForwarderStats::default())),
        Arc::new(ObservedTable::new()),
        Arc::new(enclave_netpolicy::lists::SnapshotStore::new()),
    );
    Harness {
        enforcer,
        records,
        upstream_queries,
        _upstream: upstream,
        daemon,
        upstreams: vec![upstream_addr],
        policy,
    }
}

pub(crate) fn query_packet(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
    let mut packet = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    packet.extend_from_slice(name);
    packet.extend_from_slice(&[(qtype >> 8) as u8, qtype as u8, 0x00, 0x01]);
    packet
}

pub(crate) fn rr(owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut record = Vec::from(owner);
    record.extend_from_slice(&rtype.to_be_bytes());
    record.extend_from_slice(&[0x00, 0x01]);
    record.extend_from_slice(&ttl.to_be_bytes());
    record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    record.extend_from_slice(rdata);
    record
}

pub(crate) fn peer() -> SocketAddr {
    format!("{WORKSPACE}:5353").parse().unwrap()
}

pub(crate) fn ask(harness: &Harness, id: u16, name: &[u8], qtype: u16) -> Option<Vec<u8>> {
    harness.enforcer.handle(
        &query_packet(id, name, qtype),
        peer(),
        Protocol::Udp,
        &harness.upstreams,
        &harness.policy,
    )
}

pub(crate) fn next_record(harness: &Harness) -> DecisionRecord {
    harness
        .records
        .recv_timeout(Duration::from_secs(5))
        .expect("one record")
}

pub(crate) fn allowlist_bundle() -> RawPolicyBundle {
    bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow_rule("npm", &["registry.npmjs.org"])],
        DnsPolicy::default(),
    )
}

pub(crate) fn a_answer(ip: [u8; 4], ttl: u32) -> Vec<u8> {
    rr(&[0xc0, 0x0c], dns_wire::RTYPE_A, ttl, &ip)
}

pub(crate) fn doh_bundle() -> RawPolicyBundle {
    bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow_rule("doh", &["dns.google"])],
        DnsPolicy::default(),
    )
}

pub(crate) fn install_doh(harness: &Harness) {
    let parsed = enclave_netpolicy::lists::parse::parse(
        enclave_netpolicy::lists::ListFormat::Plain,
        "dns.google\n",
        false,
    )
    .expect("parses");
    let snapshot = enclave_netpolicy::lists::Snapshot::build(&parsed.entries).expect("builds");
    harness
        .enforcer
        .snapshots
        .install("doh-endpoints", "1", snapshot);
}

pub(crate) fn wire_name(dotted: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in dotted.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}
