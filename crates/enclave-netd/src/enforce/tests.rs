use super::cache::CacheKey;
use super::*;

use std::collections::{BTreeMap, HashMap};
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
use enclave_netpolicy::decide::Reason;
use enclave_netpolicy::policy::{
    AdminFlags, CnameMode, DefaultAction, DnsPolicy, Layer, Mode, OnDeny, RawIngressPolicy,
    RawLayerDocument,
};
use enclave_netpolicy::rule::{Action, Protocol, RawRule};

use super::super::control::{read_line, send_line, DaemonToNetd, ForwarderStats, NetdToDaemon};
use super::super::dns_wire;
use super::super::record::{DecisionRecord, RecordVerdict};

const WORKSPACE: &str = "10.200.0.10";

fn allow_rule(id: &str, domains: &[&str]) -> RawRule {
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

fn deny_rule(id: &str, domains: &[&str]) -> RawRule {
    let mut rule = allow_rule(id, domains);
    rule.action = Action::Deny;
    rule
}

fn allow_cidrs(id: &str, domains: &[&str], cidrs: &[&str]) -> RawRule {
    let mut rule = allow_rule(id, domains);
    rule.cidrs = cidrs.iter().map(ToString::to_string).collect();
    rule
}

fn bundle(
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

fn workspace_policy(bundle: RawPolicyBundle, generation: u64) -> Arc<WorkspacePolicy> {
    workspace_policy_doh(bundle, generation, None)
}

fn workspace_policy_doh(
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

fn workspace_policy_v6(bundle: RawPolicyBundle, generation: u64) -> Arc<WorkspacePolicy> {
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
struct FakeDaemon {
    requests: mpsc::Receiver<NetdToDaemon>,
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

struct Harness {
    enforcer: Enforcer,
    records: mpsc::Receiver<DecisionRecord>,
    upstream_queries: mpsc::Receiver<Vec<u8>>,
    _upstream: std::thread::JoinHandle<()>,
    daemon: FakeDaemon,
    upstreams: Vec<SocketAddr>,
    policy: Arc<WorkspacePolicy>,
}

/// Scripted upstream: answers every query with `answers` appended to
/// the echoed question, recording what it received.
fn harness(
    bundle: RawPolicyBundle,
    generation: u64,
    answers: Vec<Vec<u8>>,
    admit: bool,
) -> Harness {
    harness_with(bundle, generation, answers, Vec::new(), 0, (admit, admit))
}

fn harness_split(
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

fn harness_with(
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

fn query_packet(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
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

fn rr(owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut record = Vec::from(owner);
    record.extend_from_slice(&rtype.to_be_bytes());
    record.extend_from_slice(&[0x00, 0x01]);
    record.extend_from_slice(&ttl.to_be_bytes());
    record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    record.extend_from_slice(rdata);
    record
}

fn peer() -> SocketAddr {
    format!("{WORKSPACE}:5353").parse().unwrap()
}

fn ask(harness: &Harness, id: u16, name: &[u8], qtype: u16) -> Option<Vec<u8>> {
    harness.enforcer.handle(
        &query_packet(id, name, qtype),
        peer(),
        Protocol::Udp,
        &harness.upstreams,
        &harness.policy,
    )
}

fn next_record(harness: &Harness) -> DecisionRecord {
    harness
        .records
        .recv_timeout(Duration::from_secs(5))
        .expect("one record")
}

fn allowlist_bundle() -> RawPolicyBundle {
    bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow_rule("npm", &["registry.npmjs.org"])],
        DnsPolicy::default(),
    )
}

fn a_answer(ip: [u8; 4], ttl: u32) -> Vec<u8> {
    rr(&[0xc0, 0x0c], dns_wire::RTYPE_A, ttl, &ip)
}

fn doh_bundle() -> RawPolicyBundle {
    bundle(
        Mode::Enforce,
        DefaultAction::Deny,
        vec![allow_rule("doh", &["dns.google"])],
        DnsPolicy::default(),
    )
}

fn install_doh(harness: &Harness) {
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

#[test]
fn doh_endpoint_answers_emit_policy_and_feed_insertions() {
    // An allowed DoH endpoint emits the policy insertion plus a
    // DoH feed insertion; the answer relays when both admit.
    let bundle = doh_bundle();
    let mut fed = harness(bundle.clone(), 1, vec![a_answer([8, 8, 8, 8], 300)], true);
    install_doh(&fed);
    fed.policy = workspace_policy_doh(bundle, 1, Some("doh-endpoints@1".to_string()));
    let response = ask(&fed, 0x2022, b"\x03dns\x06google\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let first = fed
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("policy insert");
    assert!(matches!(first, NetdToDaemon::InsertAddrs { .. }));
    let second = fed
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("doh insert");
    match second {
        NetdToDaemon::InsertDoh { name, addrs, .. } => {
            assert_eq!(name, "dns.google");
            assert_eq!(addrs, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);
        }
        other => panic!("expected InsertDoh, got {other:?}"),
    }
}

#[test]
fn refused_doh_feed_fails_the_answer_closed() {
    // The policy admits but the doh feed refuses: the endpoint's
    // addresses missed the doh sets, so the answer must not relay
    // them into a bypass.
    let bundle = doh_bundle();
    let mut fed = harness_split(
        bundle.clone(),
        1,
        vec![a_answer([8, 8, 8, 8], 300)],
        true,
        false,
    );
    install_doh(&fed);
    fed.policy = workspace_policy_doh(bundle, 1, Some("doh-endpoints@1".to_string()));
    let response = ask(&fed, 0x2023, b"\x03dns\x06google\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 2, "SERVFAIL, not a bypass");
    let record = next_record(&fed);
    assert_eq!(record.rule_id.as_deref(), Some("doh-feed"));
}

#[test]
fn answer_time_reattributes_to_the_decider() {
    // Both rules grant the name provisionally through unknown
    // CIDRs; "wide" wins the query-time tie by document order.
    // The 8.x answer only the second rule covers, so the record
    // must name it, not the provisional granter.
    let split = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![
                allow_cidrs("wide", &["a.test"], &["10.0.0.0/8"]),
                allow_cidrs("narrow", &["b.test"], &["8.0.0.0/8"]),
            ],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([8, 8, 8, 8], 300)],
        true,
    );
    let response = ask(&split, 0x1011, b"\x01x\x04test\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&split);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.rule_id.as_deref(), Some("narrow"));
}

#[test]
fn allowed_names_forward_insert_and_relay() {
    let harness = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response = ask(&harness, 0x1001, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    assert_eq!(&response[0..2], &[0x10, 0x01]);
    assert_eq!(response[3] & 0x0f, 0);
    harness
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    match harness
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs {
            name,
            rule,
            addrs,
            ttl_secs,
            ..
        } => {
            assert_eq!(name, "registry.npmjs.org");
            assert_eq!(rule.as_deref(), Some("npm"));
            assert_eq!(addrs, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
            assert_eq!(ttl_secs, 310);
        }
        other => panic!("expected insert, got {other:?}"),
    }
    let record = next_record(&harness);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.rule_id.as_deref(), Some("npm"));
    assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
    assert_eq!(record.policy_generation, Some(1));
}

#[test]
fn provisional_allows_collapse_when_no_rule_covers_the_answer() {
    // Mixed rule: the name leg misses and the CIDR leg is Unknown at
    // T2, so the name decision forwards provisionally...
    let mut rule = allow_rule("web", &["svc.test"]);
    rule.cidrs = vec!["10.200.0.0/24".to_string()];
    let denied = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![rule],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([8, 8, 8, 8], 300)],
        true,
    );
    let response = ask(&denied, 0x2001, b"\x04evil\x07invalid\x00", 1).expect("answered");
    // ...the forward completes the knowledge (upstream sees it)...
    denied
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    // ...and the public answer collapses to NXDOMAIN with no insert.
    assert_eq!(response[3] & 0x0f, 3);
    assert!(denied.daemon.requests.try_recv().is_err());
    let record = next_record(&denied);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("default"));

    // An in-rule answer stands: relayed and inserted.
    let mut rule = allow_rule("web", &["svc.test"]);
    rule.cidrs = vec!["10.200.0.0/24".to_string()];
    let allowed = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![rule],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([10, 200, 0, 10], 300)],
        true,
    );
    let response = ask(&allowed, 0x2002, b"\x03svc\x04test\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
    match allowed
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs {
            name, rule, addrs, ..
        } => {
            assert_eq!(name, "svc.test");
            assert_eq!(rule.as_deref(), Some("web"));
            assert_eq!(addrs, vec!["10.200.0.10".parse::<IpAddr>().unwrap()]);
        }
        other => panic!("expected insert, got {other:?}"),
    }
}

#[test]
fn default_allowed_names_insert_without_a_rule() {
    let open = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response = ask(&open, 0x1011, b"\x07example\x03com\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
    match open
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs { rule, .. } => assert_eq!(rule, None),
        other => panic!("expected insert, got {other:?}"),
    }
}

#[test]
fn denied_names_answer_nxdomain_without_upstreaming() {
    let harness = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response = ask(&harness, 0x1002, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 3);
    assert!(harness.daemon.requests.try_recv().is_err());
    assert!(harness.upstream_queries.try_recv().is_err());
    let record = next_record(&harness);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("default"));
    assert!(record.answers.is_empty());
}

#[test]
fn on_deny_refused_and_sinkhole_shape_answers() {
    let refused_dns = DnsPolicy {
        on_deny: OnDeny::Refused,
        ..DnsPolicy::default()
    };
    let refused = harness(
        bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), refused_dns),
        1,
        Vec::new(),
        true,
    );
    let response = ask(&refused, 0x1003, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 5);

    let sink_dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        sinkhole_address: Some("192.0.2.1".parse().unwrap()),
        ..DnsPolicy::default()
    };
    let sink = harness(
        bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), sink_dns),
        1,
        Vec::new(),
        true,
    );
    let response = ask(&sink, 0x1004, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    let records = dns_wire::parse_answers(&response).expect("sink parses");
    assert_eq!(records[0].rdata, vec![192, 0, 2, 1]);

    // No explicit address: the proxy-served default, not NXDOMAIN.
    let default_dns = DnsPolicy {
        on_deny: OnDeny::Sinkhole,
        sinkhole_address: None,
        ..DnsPolicy::default()
    };
    let default = harness(
        bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), default_dns),
        1,
        Vec::new(),
        true,
    );
    let response = ask(&default, 0x1005, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
    let records = dns_wire::parse_answers(&response).expect("default sink parses");
    assert_eq!(
        records[0].rdata,
        vec![192, 0, 2, 1],
        "default sinkhole must answer its address"
    );
}

#[test]
fn monitor_mode_relays_soft_denies_as_would_deny() {
    let monitoring = harness(
        bundle(
            Mode::Monitor,
            DefaultAction::Deny,
            vec![allow_rule("npm", &["registry.npmjs.org"])],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let response =
        ask(&monitoring, 0x1005, b"\x04evil\x07example\x03com\x00", 1).expect("relayed in monitor");
    assert_eq!(response[3] & 0x0f, 0);
    monitoring
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    let record = next_record(&monitoring);
    assert_eq!(record.verdict, RecordVerdict::WouldDeny);
    assert_eq!(record.mode, Mode::Monitor);
    assert!(
        monitoring.daemon.requests.try_recv().is_err(),
        "monitor must not insert: no T1 consumer"
    );
}

#[test]
fn observed_table_isolates_names_workspaces_and_expiry() {
    let table = ObservedTable::new();
    let workspace: IpAddr = "10.200.0.12".parse().unwrap();
    let other: IpAddr = "10.200.0.13".parse().unwrap();
    let addr: IpAddr = "10.200.0.1".parse().unwrap();
    table.note(workspace, "tls.test", &[addr], 60);
    assert!(table.contains(workspace, "tls.test", addr));
    // Another name sharing the workspace must not inherit it.
    assert!(!table.contains(workspace, "server.test", addr));
    // Another workspace must not inherit it either.
    assert!(!table.contains(other, "tls.test", addr));
    // Zero TTL expires on arrival.
    table.note(workspace, "gone.test", &[addr], 0);
    assert!(!table.contains(workspace, "gone.test", addr));
}

fn wire_name(dotted: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in dotted.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

#[test]
fn cname_chains_past_the_hop_budget_fail_closed() {
    // 17 CNAME hops with no denies anywhere: the scan budget
    // ends at 16 with chain left, so the answer must deny
    // rather than admit unscanned members.
    let mut answers = Vec::new();
    let mut owner = wire_name("shop.example.com");
    for hop in 0..17 {
        let target = wire_name(&format!("hop{hop}.cdn.test"));
        answers.push(rr(&owner, dns_wire::RTYPE_CNAME, 300, &target));
        owner = target;
    }
    let chained = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        answers,
        true,
    );
    let response = ask(&chained, 0x1007, b"\x04shop\x07example\x03com\x00", 1).expect("answered");
    assert_ne!(response[3] & 0x0f, 0);
    let record = next_record(&chained);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(
        record.rule_id.as_deref(),
        Some("builtin:cname-chain-too-long")
    );
}

#[test]
fn cname_chain_aware_denies_cloaked_trackers() {
    let cloaked = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            vec![deny_rule("no-track", &["tracker.example"])],
            DnsPolicy::default(),
        ),
        1,
        vec![
            rr(
                &[0xc0, 0x0c],
                dns_wire::RTYPE_CNAME,
                300,
                b"\x07tracker\x07example\x00",
            ),
            rr(
                b"\x07tracker\x07example\x00",
                dns_wire::RTYPE_A,
                300,
                &[203, 0, 113, 7],
            ),
        ],
        true,
    );
    let response = ask(&cloaked, 0x1006, b"\x04shop\x07example\x03com\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 3);
    let record = next_record(&cloaked);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("no-track"));
}

#[test]
fn relayed_https_answers_lose_their_ech_param() {
    // Priority 1, root target, one ECH parameter.
    let mut rdata = vec![0x00, 0x01, 0x00];
    rdata.extend_from_slice(&dns_wire::SVC_PARAM_ECH.to_be_bytes());
    rdata.extend_from_slice(&[0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    let https = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        vec![rr(&[0xc0, 0x0c], dns_wire::RTYPE_HTTPS, 300, &rdata)],
        true,
    );
    let response = ask(&https, 0x1010, b"\x07example\x03com\x00", 65).expect("answered");
    let records = dns_wire::parse_answers(&response).expect("parses");
    assert_eq!(records.len(), 1);
    let hints = records[0].https.clone().expect("hints");
    assert!(!hints.has_ech, "relayed hints must not offer ECH");
}

#[test]
fn cname_chain_aware_allows_unlisted_cdn_targets() {
    let cdn = harness(
        allowlist_bundle(),
        1,
        vec![
            rr(
                &[0xc0, 0x0c],
                dns_wire::RTYPE_CNAME,
                300,
                b"\x05cdn01\x07example\x03net\x00",
            ),
            rr(
                b"\x05cdn01\x07example\x03net\x00",
                dns_wire::RTYPE_A,
                300,
                &[93, 184, 216, 34],
            ),
        ],
        true,
    );
    let response = ask(&cdn, 0x1007, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&cdn);
    assert_eq!(record.verdict, RecordVerdict::Allow);
}

#[test]
fn rebinding_answers_fail_closed_unless_excepted() {
    let rebound = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([192, 168, 1, 1], 300)],
        true,
    );
    let response = ask(&rebound, 0x1008, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 2);
    let record = next_record(&rebound);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.reason, Reason::RebindingBlocked);
    assert!(rebound.daemon.requests.try_recv().is_err());

    let excepted = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_cidrs(
                "corp",
                &["intranet.corp.example"],
                &["192.168.0.0/16"],
            )],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([192, 168, 1, 1], 300)],
        true,
    );
    let response =
        ask(&excepted, 0x1009, b"\x08intranet\x04corp\x07example\x00", 1).expect("relayed");
    assert_eq!(response[3] & 0x0f, 0);
}

#[test]
fn disabling_private_blocking_relays_private_but_not_unusable() {
    let open = DnsPolicy {
        block_private_answers: false,
        ..DnsPolicy::default()
    };
    let lan = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            open.clone(),
        ),
        1,
        vec![a_answer([192, 168, 1, 1], 300)],
        true,
    );
    let response = ask(&lan, 0x100c, b"\x03lan\x04test\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0, "private relays when unblocked");
    let zero = harness(
        bundle(Mode::Enforce, DefaultAction::Allow, Vec::new(), open),
        1,
        vec![a_answer([0, 0, 0, 0], 300)],
        true,
    );
    let response = ask(&zero, 0x100d, b"\x04zero\x04test\x00", 1).expect("answered");
    assert_ne!(
        response[3] & 0x0f,
        0,
        "unusable answers drop unconditionally"
    );
}

#[test]
fn builtin_ranges_ignore_the_rebinding_exception() {
    // 169.254.169.254 with an explicit CIDR rule: the rebinding
    // filter excepts it, but hardcoded metadata protection still
    // denies at collapse. Explicit listing opens RFC1918, ULA,
    // and CGNAT answers only — never builtin ranges.
    let meta = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_cidrs("meta", &["meta.test"], &["169.254.169.254/32"])],
            DnsPolicy::default(),
        ),
        1,
        vec![a_answer([169, 254, 169, 254], 300)],
        true,
    );
    let response = ask(&meta, 0x100b, b"\x04meta\x04test\x00", 1).expect("answered");
    assert_ne!(response[3] & 0x0f, 0);
    let record = next_record(&meta);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.rule_id.as_deref(), Some("builtin:metadata"));
}

#[test]
fn refused_insertions_fail_closed_with_capacity() {
    let refused = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        false,
    );
    let response = ask(&refused, 0x100a, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 2);
    let record = next_record(&refused);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.reason, Reason::Capacity);
    assert_eq!(record.rule_id.as_deref(), Some("npm"));
}

#[test]
fn cached_answers_serve_without_upstreaming() {
    let cached = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let first = ask(&cached, 0x100b, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    assert_eq!(&first[0..2], &[0x10, 0x0b]);
    cached
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit once");
    let second =
        ask(&cached, 0x200b, b"\x08registry\x05npmjs\x03org\x00", 1).expect("served from cache");
    assert_eq!(&second[0..2], &[0x20, 0x0b]);
    assert_eq!(&second[2..], &first[2..]);
    assert!(cached.upstream_queries.try_recv().is_err());
    let _ = next_record(&cached);
    let record = next_record(&cached);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
}

#[test]
fn aaaa_suppression_answers_empty_without_v6_egress() {
    let suppressed = harness(allowlist_bundle(), 1, Vec::new(), true);
    let response =
        ask(&suppressed, 0x100c, b"\x08registry\x05npmjs\x03org\x00", 28).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert!(suppressed.upstream_queries.try_recv().is_err());
    let record = next_record(&suppressed);
    assert_eq!(record.verdict, RecordVerdict::Allow);
}

#[test]
fn v6_answers_filter_without_egress_and_insert_with_it() {
    let name = b"\x08registry\x05npmjs\x03org\x00";
    let aaaa = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07,
    ];
    let answers = vec![
        a_answer([93, 184, 216, 34], 300),
        rr(&[0xc0, 0x0c], dns_wire::RTYPE_AAAA, 300, &aaaa),
    ];
    // Without egress only v4 reaches the record and the insertion.
    let gated = harness(allowlist_bundle(), 1, answers.clone(), true);
    let response = ask(&gated, 0x1010, name, 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&gated);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
    match gated
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert")
    {
        NetdToDaemon::InsertAddrs { addrs, .. } => {
            assert_eq!(addrs, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        }
        other => panic!("expected InsertAddrs, got {other:?}"),
    }
    // With egress both families insert.
    let mut dual = harness(allowlist_bundle(), 1, answers, true);
    dual.policy = workspace_policy_v6(allowlist_bundle(), 1);
    let response = ask(&dual, 0x1011, name, 28).expect("answered");
    assert_eq!(response[3] & 0x0f, 0);
    let record = next_record(&dual);
    assert_eq!(
        record.answers,
        vec!["93.184.216.34".to_string(), "2001:db8::7".to_string(),]
    );
    match dual
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert")
    {
        NetdToDaemon::InsertAddrs { addrs, .. } => {
            assert_eq!(
                addrs,
                vec![
                    "93.184.216.34".parse::<IpAddr>().unwrap(),
                    "2001:db8::7".parse::<IpAddr>().unwrap(),
                ]
            );
        }
        other => panic!("expected InsertAddrs, got {other:?}"),
    }
}

#[test]
fn strict_cname_requires_every_member_allowed() {
    let dns = DnsPolicy {
        cname: CnameMode::Strict,
        ..DnsPolicy::default()
    };
    let strict = harness(
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_rule("npm", &["registry.npmjs.org"])],
            dns,
        ),
        1,
        vec![
            rr(
                &[0xc0, 0x0c],
                dns_wire::RTYPE_CNAME,
                300,
                b"\x05cdn01\x07example\x03net\x00",
            ),
            rr(
                b"\x05cdn01\x07example\x03net\x00",
                dns_wire::RTYPE_A,
                300,
                &[93, 184, 216, 34],
            ),
        ],
        true,
    );
    let response = ask(&strict, 0x100e, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
    assert_eq!(response[3] & 0x0f, 3);
    let record = next_record(&strict);
    assert_eq!(record.verdict, RecordVerdict::Deny);
}

#[test]
fn negative_answers_cache_on_the_soa_minimum() {
    let mname = b"\x02ns\x07example\x03com\x00";
    let rname = b"\x05admin\x07example\x03com\x00";
    let mut rdata = Vec::from(&mname[..]);
    rdata.extend_from_slice(rname);
    for value in [1u32, 7200, 3600, 1209600, 120] {
        rdata.extend_from_slice(&value.to_be_bytes());
    }
    let soa = rr(&[0xc0, 0x0c], dns_wire::RTYPE_SOA, 3600, &rdata);
    let nx = harness_with(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        Vec::new(),
        vec![soa],
        3,
        (true, true),
    );
    let first = ask(&nx, 0x100f, b"\x07missing\x07example\x03com\x00", 1).expect("relayed");
    assert_eq!(first[3] & 0x0f, 3);
    nx.upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit once");
    let second =
        ask(&nx, 0x200f, b"\x07missing\x07example\x03com\x00", 1).expect("served from cache");
    assert_eq!(&second[0..2], &[0x20, 0x0f]);
    assert_eq!(second[3] & 0x0f, 3);
    assert!(nx.upstream_queries.try_recv().is_err());
    assert!(nx.daemon.requests.try_recv().is_err());
}

#[test]
fn silent_daemons_time_out_closed() {
    let (client, _silent) = UnixStream::pair().expect("socketpair");
    let pending: PendingInserts = Arc::new(Mutex::new(HashMap::new()));
    let inserts = InsertClient::new(Arc::new(Mutex::new(client)), pending);
    let admitted = inserts.request(
        WORKSPACE.parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
    );
    assert!(!admitted);
}

#[test]
fn cache_reput_does_not_grow_the_order_queue() {
    let cache = DnsCache::new();
    let key = CacheKey {
        workspace: "10.200.0.1".parse().unwrap(),
        generation: 1,
        name: "x.test".to_string(),
        qtype: 1,
    };
    for _ in 0..100 {
        cache.put(key.clone(), vec![1], Vec::new(), 300);
    }
    let inner = cache.inner.lock().expect("lock");
    assert_eq!(inner.map.len(), 1);
    assert_eq!(
        inner.order.len(),
        1,
        "re-put must refresh in place, not queue duplicates"
    );
}

#[test]
fn cache_entries_do_not_cross_generations() {
    let first = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    ask(&first, 0x1010, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    first
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    // Same enforcer, new generation: the old template must not serve.
    let policy2 = workspace_policy(allowlist_bundle(), 2);
    first
        .enforcer
        .policies
        .lock()
        .expect("table")
        .insert(WORKSPACE.parse().unwrap(), Arc::clone(&policy2));
    let response = first
        .enforcer
        .handle(
            &query_packet(0x2010, b"\x08registry\x05npmjs\x03org\x00", 1),
            peer(),
            Protocol::Udp,
            &first.upstreams,
            &policy2,
        )
        .expect("relayed");
    assert_eq!(&response[0..2], &[0x20, 0x10]);
    first
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit again");
}

#[test]
fn eviction_drops_one_workspace_across_generations() {
    // Policy installs evict the re-rendered workspace so cached
    // answers resolve fresh and re-insert their pins; neighbors
    // keep serving from cache.
    let cache = DnsCache::new();
    let key = |workspace: &str, generation: u64| CacheKey {
        workspace: workspace.parse().unwrap(),
        generation,
        name: "svc.test".to_string(),
        qtype: 1,
    };
    cache.put(
        key("10.200.0.9", 2),
        vec![1],
        vec!["10.0.0.1".to_string()],
        300,
    );
    cache.put(
        key("10.200.0.9", 3),
        vec![2],
        vec!["10.0.0.2".to_string()],
        300,
    );
    cache.put(
        key("10.200.0.10", 2),
        vec![3],
        vec!["10.0.0.3".to_string()],
        300,
    );
    cache.evict_workspace("10.200.0.9".parse().unwrap());
    assert!(cache.get(&key("10.200.0.9", 2)).is_none());
    assert!(cache.get(&key("10.200.0.9", 3)).is_none());
    assert!(cache.get(&key("10.200.0.10", 2)).is_some());
}

#[test]
fn wire_ttls_clamp_to_the_effective_bounds() {
    let clamped = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 86400)],
        true,
    );
    let response = ask(&clamped, 0x100d, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    let records = dns_wire::parse_answers(&response).expect("parses");
    assert_eq!(records[0].ttl, 3600);
    match clamped
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs { ttl_secs, .. } => assert_eq!(ttl_secs, 3610),
        other => panic!("expected insert, got {other:?}"),
    }
}
