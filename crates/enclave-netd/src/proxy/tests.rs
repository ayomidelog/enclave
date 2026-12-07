use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use enclave_netpolicy::decide::{Reason, Tier};
use enclave_netpolicy::peek::{self, Peeked};
use enclave_netpolicy::policy::{Layer, Mode};
use enclave_netpolicy::rule::EnforcementLevel;
use enclave_netpolicy::url::{HostRef, RequestScheme};

use super::super::control::ForwarderStats;
use super::super::enforce::{ObservedTable, WorkspacePolicy};
use super::super::record::{DecisionRecord, RecordVerdict};

use super::explicit::*;
use super::filter::*;
use super::outcome::*;
use super::tls::*;
use super::types::*;

use std::collections::BTreeMap;
use std::path::Path;

use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
use enclave_netpolicy::decide::EmptyLists;
use enclave_netpolicy::policy::{AdminFlags, DefaultAction, DnsPolicy, RawLayerDocument};
use enclave_netpolicy::rule::{Action as RuleAction, RawRule};

fn issuer_paths(dir: &Path, hosts: &[&str]) -> (PathBuf, PathBuf) {
    enclave_ca::ensure_ca(dir).expect("ca");
    let hosts: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
    enclave_ca::refresh_issuer(dir, &hosts).expect("issuer");
    (
        enclave_ca::issuer_cert_path(dir),
        enclave_ca::issuer_key_path(dir),
    )
}

fn raw_rule(id: &str, action: RuleAction, domains: &[&str], cidrs: &[&str]) -> RawRule {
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

fn policy(default: DefaultAction, rules: Vec<RawRule>) -> enclave_netpolicy::policy::Policy {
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

fn tls(sni: Option<&str>) -> Peeked {
    Peeked::Tls(enclave_netpolicy::peek::ClientHello {
        sni: sni.map(str::to_string),
        alpn: Vec::new(),
        has_ech: false,
    })
}

fn http(host: Option<&str>) -> Peeked {
    Peeked::Http(enclave_netpolicy::peek::HttpRequestLine {
        method: "GET".to_string(),
        target: "/".to_string(),
        host: host.map(str::to_string),
    })
}

fn dst(ip: &str) -> SocketAddr {
    format!("{ip}:443").parse().unwrap()
}

#[test]
fn sni_and_host_follow_the_name_decision() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule("web", RuleAction::Allow, &["example.com"], &[])],
    );
    let allowed = decide_connection(
        &policy,
        false,
        &tls(Some("example.com")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(allowed.verdict, T3Verdict::Splice));
    assert_eq!(allowed.record, RecordVerdict::Allow);
    assert_eq!(allowed.rule_id.as_deref(), Some("web"));

    let denied = decide_connection(
        &policy,
        false,
        &tls(Some("evil.example")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(denied.verdict, T3Verdict::Deny(DenyHow::Close)));
    assert_eq!(denied.record, RecordVerdict::Deny);

    let http_denied = decide_connection(
        &policy,
        false,
        &http(Some("evil.example")),
        &"93.184.216.34:80".parse().unwrap(),
        &EmptyLists,
    );
    assert!(matches!(
        http_denied.verdict,
        T3Verdict::Deny(DenyHow::Http403 { .. })
    ));
}

#[test]
fn unlisted_sni_cannot_ride_an_admitted_address() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule(
            "web",
            RuleAction::Allow,
            &["example.com"],
            &["93.184.216.0/24"],
        )],
    );
    // Listed SNI to an admitted address splices, attributed to the
    // admitting name rule rather than the CIDR branch.
    let allowed = decide_connection(
        &policy,
        false,
        &tls(Some("example.com")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(allowed.verdict, T3Verdict::Splice));
    assert_eq!(allowed.record, RecordVerdict::Allow);
    assert_eq!(allowed.rule_id.as_deref(), Some("web"));
    // Unlisted SNI to the same admitted address denies by default.
    let denied = decide_connection(
        &policy,
        false,
        &tls(Some("evil.test")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(denied.verdict, T3Verdict::Deny(_)));
    assert_eq!(denied.record, RecordVerdict::Deny);
    assert_eq!(denied.reason, Reason::Default);
    assert_eq!(denied.rule_id.as_deref(), Some("default"));
}

#[test]
fn default_allow_admits_unlisted_sni_but_deny_rules_block() {
    let policy = policy(
        DefaultAction::Allow,
        vec![
            raw_rule("web", RuleAction::Allow, &["example.com"], &[]),
            raw_rule("bad", RuleAction::Deny, &["evil.test"], &[]),
        ],
    );
    let open = decide_connection(
        &policy,
        false,
        &tls(Some("random.test")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(open.verdict, T3Verdict::Splice));
    assert_eq!(open.record, RecordVerdict::Allow);
    assert_eq!(open.rule_id.as_deref(), Some("default"));
    let blocked = decide_connection(
        &policy,
        false,
        &tls(Some("evil.test")),
        &dst("93.184.216.34"),
        &EmptyLists,
    );
    assert!(matches!(blocked.verdict, T3Verdict::Deny(_)));
    assert_eq!(blocked.record, RecordVerdict::Deny);
    assert_eq!(blocked.rule_id.as_deref(), Some("bad"));
}

#[test]
fn missing_names_need_static_cover_or_permission() {
    let policy = policy(
        DefaultAction::Deny,
        vec![
            raw_rule("lan", RuleAction::Allow, &[], &["10.20.0.0/16"]),
            raw_rule(
                "web",
                RuleAction::Allow,
                &["example.com"],
                &["10.30.0.0/16"],
            ),
        ],
    );
    let covered = decide_connection(&policy, false, &tls(None), &dst("10.20.1.9"), &EmptyLists);
    assert!(matches!(covered.verdict, T3Verdict::Splice));
    assert_eq!(covered.rule_id.as_deref(), Some("lan"));
    // A domain rule's CIDR does not cover nameless access: the name
    // is required.
    let named = decide_connection(&policy, false, &tls(None), &dst("10.30.1.9"), &EmptyLists);
    assert!(matches!(named.verdict, T3Verdict::Deny(_)));
    assert_eq!(named.reason, Reason::NoSni);

    let bare = decide_connection(&policy, false, &tls(None), &dst("8.8.8.8"), &EmptyLists);
    assert!(matches!(bare.verdict, T3Verdict::Deny(_)));
    assert_eq!(bare.reason, Reason::NoSni);

    let mut open = policy;
    open.tls.allow_no_sni = true;
    let permitted = decide_connection(&open, false, &tls(None), &dst("8.8.8.8"), &EmptyLists);
    assert!(matches!(permitted.verdict, T3Verdict::Splice));
}

#[test]
fn ech_blocks_by_default_and_evaluates_outer_when_allowed() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule("web", RuleAction::Allow, &["example.com"], &[])],
    );
    let peeked = Peeked::Tls(enclave_netpolicy::peek::ClientHello {
        sni: Some("example.com".to_string()),
        alpn: Vec::new(),
        has_ech: true,
    });
    let blocked = decide_connection(&policy, false, &peeked, &dst("93.184.216.34"), &EmptyLists);
    assert!(matches!(blocked.verdict, T3Verdict::Deny(_)));
    assert_eq!(blocked.reason, Reason::EchBlocked);

    let mut outer = policy;
    outer.tls.ech = enclave_netpolicy::policy::EchMode::OuterSniOnly;
    let allowed = decide_connection(&outer, false, &peeked, &dst("93.184.216.34"), &EmptyLists);
    assert!(matches!(allowed.verdict, T3Verdict::Splice));
}

#[test]
fn unknown_and_invalid_follow_mode_and_knob() {
    let policy = policy(DefaultAction::Deny, Vec::new());
    let unknown = decide_connection(
        &policy,
        false,
        &Peeked::Unknown,
        &dst("8.8.8.8"),
        &EmptyLists,
    );
    assert!(matches!(unknown.verdict, T3Verdict::Deny(DenyHow::Reset)));

    let mut soft = policy;
    soft.mode = Mode::Monitor;
    let observed = decide_connection(&soft, false, &Peeked::Unknown, &dst("8.8.8.8"), &EmptyLists);
    assert!(matches!(observed.verdict, T3Verdict::Splice));
    assert_eq!(observed.record, RecordVerdict::WouldDeny);
}

#[test]
fn host_values_strip_to_bare_names() {
    assert_eq!(host_name("example.com"), Some("example.com".to_string()));
    assert_eq!(
        host_name("example.com:8080"),
        Some("example.com".to_string())
    );
    assert_eq!(
        host_name("user@example.com"),
        Some("example.com".to_string())
    );
    assert_eq!(host_name("[::1]:8080"), Some("::1".to_string()));
    assert_eq!(host_name("example.com."), Some("example.com".to_string()));
    assert_eq!(host_name(""), None);
    assert_eq!(host_name(":8080"), None);
}

fn explicit_target(method: &str, target: &str, host: Option<&str>) -> Option<(String, u16, bool)> {
    parse_explicit_target(method, target, host)
        .map(|parsed| (parsed.host, parsed.port, parsed.connect))
}

#[test]
fn explicit_targets_parse_connect_absolute_and_origin_forms() {
    // CONNECT takes authority-form with a required port.
    assert_eq!(
        explicit_target("CONNECT", "example.com:443", Some("example.com")),
        Some(("example.com".to_string(), 443, true))
    );
    assert_eq!(
        explicit_target("CONNECT", "example.com:443", None),
        Some(("example.com".to_string(), 443, true))
    );
    assert_eq!(explicit_target("CONNECT", "example.com", None), None);
    assert_eq!(explicit_target("CONNECT", "example.com:0", None), None);
    assert_eq!(
        explicit_target("CONNECT", "example.com:443", Some("other.test")),
        None
    );
    // Absolute-form takes http(s) URLs with default ports.
    assert_eq!(
        explicit_target("GET", "http://example.com/a?b=c", Some("example.com")),
        Some(("example.com".to_string(), 80, false))
    );
    assert_eq!(
        explicit_target("GET", "https://example.com:8443/a", None),
        Some(("example.com".to_string(), 8443, false))
    );
    assert_eq!(explicit_target("GET", "ftp://example.com/a", None), None);
    assert_eq!(
        explicit_target("GET", "http://example.com/", Some("other.test")),
        None
    );
    // Origin-form takes the destination from Host.
    assert_eq!(
        explicit_target("GET", "/a", Some("example.com")),
        Some(("example.com".to_string(), 80, false))
    );
    assert_eq!(
        explicit_target("GET", "/a", Some("example.com:8080")),
        Some(("example.com".to_string(), 8080, false))
    );
    assert_eq!(explicit_target("GET", "/a", None), None);
    assert_eq!(
        explicit_target("GET", "example.com", Some("example.com")),
        None
    );
    // Bracketed literals pass through; bare v6 is ambiguous.
    assert_eq!(
        explicit_target("CONNECT", "[::1]:443", None),
        Some(("::1".to_string(), 443, true))
    );
    assert_eq!(explicit_target("CONNECT", "::1", None), None);
}

fn test_proxy() -> (Shared, mpsc::Receiver<DecisionRecord>) {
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

fn workspace_policy() -> Arc<WorkspacePolicy> {
    workspace_policy_with(Vec::new())
}

fn workspace_policy_with(rules: Vec<RawRule>) -> Arc<WorkspacePolicy> {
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
fn tcp_pair() -> (TcpStream, TcpStream) {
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

#[test]
fn connection_guard_enforces_global_cap() {
    let counts = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(Mutex::new(ForwarderStats::default()));
    let mut held = Vec::new();
    for index in 0..MAX_PROXIED_TOTAL {
        let workspace: IpAddr = format!("10.{}.{}.1", index / 256, index % 256)
            .parse()
            .unwrap();
        held.push(ConnGuard::acquire(&counts, &stats, workspace).expect("headroom below the cap"));
    }
    assert!(
        ConnGuard::acquire(&counts, &stats, "10.201.0.1".parse().unwrap()).is_none(),
        "the global cap refuses past {MAX_PROXIED_TOTAL}"
    );
    drop(held);
    assert!(
        ConnGuard::acquire(&counts, &stats, "10.201.0.1".parse().unwrap()).is_some(),
        "released flows free the cap"
    );
    // The per-workspace cap still binds below the global one.
    let mut single = Vec::new();
    for _ in 0..MAX_PROXIED_PER_WORKSPACE {
        single.push(
            ConnGuard::acquire(&counts, &stats, "10.202.0.1".parse().unwrap())
                .expect("headroom below the per-workspace cap"),
        );
    }
    assert!(
        ConnGuard::acquire(&counts, &stats, "10.202.0.1".parse().unwrap()).is_none(),
        "the per-workspace cap refuses past {MAX_PROXIED_PER_WORKSPACE}"
    );
}

#[test]
fn intercept_ech_splices_per_outer_name_when_allowed() {
    let policy = workspace_policy();
    let hello = enclave_netpolicy::peek::ClientHello {
        sni: Some("example.com".to_string()),
        alpn: Vec::new(),
        has_ech: true,
    };
    assert!(matches!(
        intercept_decision(None, &policy.compiled.policy, &hello),
        Intercept::Deny(Reason::EchBlocked)
    ));
    let mut outer = workspace_policy();
    Arc::get_mut(&mut outer)
        .expect("sole owner")
        .compiled
        .policy
        .tls
        .ech = enclave_netpolicy::policy::EchMode::OuterSniOnly;
    assert!(matches!(
        intercept_decision(None, &outer.compiled.policy, &hello),
        Intercept::Splice
    ));
}

#[test]
fn soft_denied_explicit_connect_refuses_without_dialing() {
    use std::io::Read;
    let (proxy, _records) = test_proxy();
    let mut policy = workspace_policy();
    Arc::get_mut(&mut policy)
        .expect("sole owner")
        .compiled
        .policy
        .mode = Mode::Monitor;
    let (mut client_side, proxy_side) = tcp_pair();
    let peeked = Peeked::Http(peek::HttpRequestLine {
        method: "CONNECT".to_string(),
        target: "evil.test:443".to_string(),
        host: Some("evil.test".to_string()),
    });
    proxy.serve_explicit(
        proxy_side,
        policy,
        "10.200.0.9:40000".parse().unwrap(),
        "10.200.0.9".parse().unwrap(),
        peeked,
        Vec::new(),
    );
    let mut out = Vec::new();
    client_side.read_to_end(&mut out).ok();
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.contains("403"),
        "soft-denied CONNECT refuses, got: {text}"
    );
    assert!(!text.contains("200"), "must not tunnel: {text}");
}

#[test]
fn block_page_names_the_workspace_in_its_hint() {
    let policy = workspace_policy();
    let page = render_http403(
        &policy.compiled.policy,
        Some("web"),
        Some(Layer::Workspace),
        &policy.workspace_name,
        "GET https://example.com/",
    );
    let text = String::from_utf8(page).expect("utf8");
    assert!(text.contains("rule: web (workspace layer)"));
    assert!(text.contains("enclave network explain app GET https://example.com/"));
    assert!(!text.contains("10.200"), "no raw addresses in the hint");
}

#[test]
fn revoke_closes_tracked_flows_and_unregisters() {
    use std::io::Read;
    let table: FlowTable = Arc::new(Mutex::new(HashMap::new()));
    let ids = Arc::new(AtomicU64::new(1));
    let workspace: IpAddr = "10.200.0.9".parse().unwrap();
    let (client, mut probe) = tcp_pair();
    let (upstream, _) = tcp_pair();
    let guard = FlowGuard::register(
        &table,
        &ids,
        workspace,
        ProxyMode::Splice,
        &client,
        &upstream,
    )
    .expect("registers");
    assert_eq!(revoke_flows_in(&table, workspace), 1);
    // The shutdown lands on the shared socket: the far end reads
    // EOF instead of hanging.
    let mut byte = [0u8; 1];
    assert_eq!(probe.read(&mut byte).expect("read"), 0);
    drop(guard);
    assert!(table.lock().expect("lock").is_empty());
    assert_eq!(revoke_flows_in(&table, workspace), 0);
}

#[test]
fn live_counts_split_workspaces_and_modes() {
    let table: FlowTable = Arc::new(Mutex::new(HashMap::new()));
    let ids = Arc::new(AtomicU64::new(1));
    let one: IpAddr = "10.200.0.9".parse().unwrap();
    let two: IpAddr = "10.200.0.10".parse().unwrap();
    let (client_a, _) = tcp_pair();
    let (upstream_a, _) = tcp_pair();
    let (client_b, _) = tcp_pair();
    let (upstream_b, _) = tcp_pair();
    let (client_c, _) = tcp_pair();
    let (upstream_c, _) = tcp_pair();
    let _a = FlowGuard::register(&table, &ids, one, ProxyMode::Splice, &client_a, &upstream_a)
        .expect("registers");
    let _b = FlowGuard::register(
        &table,
        &ids,
        one,
        ProxyMode::Intercept,
        &client_b,
        &upstream_b,
    )
    .expect("registers");
    let _c = FlowGuard::register(&table, &ids, two, ProxyMode::Splice, &client_c, &upstream_c)
        .expect("registers");
    let live = count_live(&table.lock().expect("lock"));
    assert_eq!(live.len(), 3);
    assert!(live.contains(&crate::control::ProxyLive {
        workspace: one,
        mode: "splice".to_string(),
        connections: 1,
    }));
    assert!(live.contains(&crate::control::ProxyLive {
        workspace: one,
        mode: "intercept".to_string(),
        connections: 1,
    }));
    assert!(live.contains(&crate::control::ProxyLive {
        workspace: two,
        mode: "splice".to_string(),
        connections: 1,
    }));
}

fn filter_head(method: &str, target: &str, host: Option<&str>) -> peek::HttpHead {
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

#[test]
fn filter_urls_judge_origin_absolute_and_hostless_forms() {
    let (proxy, _) = test_proxy();
    let workspace = workspace_policy();
    let (client, _peer) = tcp_pair();
    let (upstream, _stub) = tcp_pair();
    let mut pump = FilterPump::new(
        Box::new(client),
        Box::new(upstream),
        Vec::new(),
        Duration::from_secs(5),
    );
    let original: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();
    // Origin-form with Host: name and full URL.
    let (name, url, logged) = proxy
        .filter_url(
            &mut pump,
            &workspace,
            &filter_head("GET", "/a?x=1", Some("h.test")),
            &original,
            peer,
            RequestScheme::Http,
        )
        .expect("origin-form builds");
    assert_eq!(name.unwrap().as_str(), "h.test");
    assert_eq!(url.path_string(), "/a");
    assert_eq!(url.query, Some(vec![("x".to_string(), "1".to_string())]));
    assert_eq!(logged.as_deref(), Some("http://h.test/a"));
    // Matching absolute-form agrees with Host.
    let (name, _, _) = proxy
        .filter_url(
            &mut pump,
            &workspace,
            &filter_head("GET", "http://h.test/b", Some("h.test")),
            &original,
            peer,
            RequestScheme::Http,
        )
        .expect("absolute-form builds");
    assert_eq!(name.unwrap().as_str(), "h.test");
    // Hostless origin-form judges the destination IP, never a name.
    let (name, url, _) = proxy
        .filter_url(
            &mut pump,
            &workspace,
            &filter_head("GET", "/c", None),
            &original,
            peer,
            RequestScheme::Http,
        )
        .expect("hostless builds");
    assert!(name.is_none());
    assert!(matches!(url.host, HostRef::Ip(_)));
    // Smuggling shapes answer 400: scheme lies, Host mismatch,
    // non-path targets.
    for (target, host) in [
        ("https://h.test/a", Some("h.test")),
        ("http://evil.test/a", Some("h.test")),
        ("*", Some("h.test")),
        ("OPTIONS", Some("h.test")),
    ] {
        assert!(
            proxy
                .filter_url(
                    &mut pump,
                    &workspace,
                    &filter_head("GET", target, host),
                    &original,
                    peer,
                    RequestScheme::Http,
                )
                .is_none(),
            "{target} must not build"
        );
    }
}

fn pump_with_stub(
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
    );
    (pump, test, seen)
}

fn read_all(test: &mut TcpStream) -> Vec<u8> {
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

#[test]
fn pump_relay_stays_fast() {
    // A steady-state framed exchange (parse head, relay to stub,
    // stream the response) stays far under 5ms at p99,
    // loopback and stub thread included. Guards framing-path
    // regressions without flaking on scheduling noise.
    const EXCHANGES: usize = 500;
    let (mut pump, mut test, seen) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec();
        EXCHANGES
    ]);
    let heads = "GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n".repeat(EXCHANGES);
    test.write_all(heads.as_bytes()).expect("write");
    let mut samples = Vec::with_capacity(EXCHANGES);
    for _ in 0..EXCHANGES {
        let start = std::time::Instant::now();
        let (head, bytes) = pump.next_request().expect("head").expect("some");
        let end = pump.relay_exchange(&head, &bytes).expect("relay");
        samples.push(start.elapsed());
        assert_eq!(end, ExchangeEnd::Again);
    }
    drop(pump);
    drop(test);
    seen.join().expect("stub");
    samples.sort_unstable();
    let p99 = samples[samples.len() * 99 / 100];
    eprintln!("perf pump/relay p99={p99:?} (n={EXCHANGES}, loopback, budget=5ms)");
    assert!(
        p99 < Duration::from_millis(5),
        "pump relay p99 {p99:?} exceeds 5ms"
    );
}

#[test]
fn filter_loop_answers_transparent_connect_with_502() {
    let (proxy, _records) = test_proxy();
    let policy = workspace_policy();
    let (pump, mut test, stub) = pump_with_stub(Vec::new());
    test.write_all(b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test\r\n\r\n")
        .expect("write");
    proxy.filter_loop(
        pump,
        &policy,
        "10.200.0.9:40000".parse().unwrap(),
        "93.184.216.34:443".parse().unwrap(),
        RequestScheme::Http,
    );
    let out = read_all(&mut test);
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 502 Bad Gateway"),
        "transparent CONNECT gets a final status, got: {text}"
    );
    stub.join().ok();
}

#[test]
fn pump_relays_pipelined_exchanges_framed() {
    let (mut pump, mut test, seen) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    ]);
    // Two pipelined requests in one write: framing pairs them.
    test.write_all(
        b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\nGET /b HTTP/1.1\r\nHost: h.test\r\n\r\n",
    )
    .expect("write");
    for _ in 0..2 {
        let (head, bytes) = pump.next_request().expect("head").expect("some");
        assert_eq!(
            pump.relay_exchange(&head, &bytes).expect("relay"),
            ExchangeEnd::Again
        );
    }
    drop(pump);
    let out = read_all(&mut test);
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );
    let seen = seen.join().expect("stub");
    assert!(seen.starts_with(b"GET /a HTTP/1.1"));
    assert!(seen
        .windows(17)
        .any(|window| window == b"GET /b HTTP/1.1\r\n"));
}

#[test]
fn pump_relays_chunked_bodies_and_switches_on_101() {
    let (mut pump, mut test, _) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec(),
    ]);
    test.write_all(b"GET /c HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Again
    );
    drop(pump);
    assert_eq!(
        read_all(&mut test),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    );
    // 101 hands the rest to the opaque splice.
    let (mut pump, mut test, _) = pump_with_stub(vec![
        b"HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\n\r\n".to_vec(),
    ]);
    test.write_all(
        b"GET /ws HTTP/1.1\r\nHost: h.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Splice
    );
    drop(pump);
    let out = read_all(&mut test);
    assert!(out.starts_with(b"HTTP/1.1 101 Switching"));
}

#[test]
fn pump_closes_on_tokens_and_unframed_bodies() {
    // Explicit close token.
    let (mut pump, mut test, _) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx".to_vec(),
    ]);
    test.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Close
    );
    drop(pump);
    assert!(read_all(&mut test).ends_with(b"x"));
    // Unframed bodies drain to EOF, then close however tokens read.
    let (listener, _) = (TcpListener::bind("127.0.0.1:0").expect("bind"), ());
    let addr = listener.local_addr().expect("addr");
    let stub = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut head = vec![0u8; 1024];
        let _ = stream.read(&mut head);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nhello")
            .expect("reply");
        stream.shutdown(std::net::Shutdown::Write).expect("eof");
    });
    let (client_side, mut test) = tcp_pair();
    let upstream = TcpStream::connect(addr).expect("dial stub");
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut pump = FilterPump::new(
        Box::new(client_side),
        Box::new(upstream),
        Vec::new(),
        Duration::from_secs(5),
    );
    test.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Close
    );
    drop(pump);
    assert!(read_all(&mut test).ends_with(b"hello"));
    stub.join().expect("stub");
}

/// A rustls client config trusting exactly `roots_pem`.
fn test_client_config(roots_pem: &str) -> Arc<rustls::ClientConfig> {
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
fn test_server_config(leaf_pem: &str, key_pem: &str) -> Arc<rustls::ServerConfig> {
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

fn drive_client_handshake(
    mut conn: rustls::ClientConnection,
    mut sock: TcpStream,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).expect("client handshake");
    }
    rustls::StreamOwned::new(conn, sock)
}

fn drive_server_handshake(
    mut conn: rustls::ServerConnection,
    mut sock: TcpStream,
) -> rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).expect("server handshake");
    }
    rustls::StreamOwned::new(conn, sock)
}

#[test]
fn cert_failures_classify_apart_from_transport_errors() {
    // Only certificate rejections map to UpstreamCertInvalid;
    // transport and alert failures stay silent upstream errors.
    let cert = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
    );
    assert!(is_cert_failure(&cert));
    let bare = rustls::Error::NoCertificatesPresented;
    let missing = std::io::Error::new(std::io::ErrorKind::InvalidData, bare);
    assert!(is_cert_failure(&missing));
    let alert = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
    );
    assert!(!is_cert_failure(&alert));
    let plain = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
    assert!(!is_cert_failure(&plain));
}

#[test]
fn alpn_mismatch_fails_closed_both_directions() {
    // Adversarial: an h2-only client against the h1-only server
    // leg must fail the handshake on both sides (no overlap, no
    // fallback), never negotiate something the filter can't frame.
    let dir = std::env::temp_dir().join(format!("enclave-alpnx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let ca_paths = enclave_ca::ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&ca_paths.0).expect("read ca");
    let issuer = issuer_paths(&dir, &["o.test"]);
    let (leaf_pem, key_pem) = enclave_ca::issue_leaf(&issuer, "o.test").expect("leaf");
    let mut server_cfg = (*test_server_config(&leaf_pem, &key_pem)).clone();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(server_cfg);

    let (server_side, client_side) = tcp_pair();
    let client_thread = std::thread::spawn(move || {
        let mut config = (*test_client_config(&ca_pem)).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name).expect("client conn");
        let mut sock = client_side;
        while conn.is_handshaking() {
            if conn.complete_io(&mut sock).is_err() {
                return false;
            }
        }
        true
    });
    let mut server_conn = rustls::ServerConnection::new(server_cfg).expect("server conn");
    let mut sock = server_side;
    let mut server_done = true;
    while server_conn.is_handshaking() {
        if server_conn.complete_io(&mut sock).is_err() {
            server_done = false;
            break;
        }
    }
    assert!(!server_done, "server must reject h2-only");
    assert!(
        !client_thread.join().expect("client"),
        "client must fail too"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn peeked_prefix_feeds_a_complete_server_handshake() {
    // The intercept client leg, minus dial/upstream: peek a real
    // ClientHello, feed the consumed prefix via read_tls, then
    // drive. The handshake must complete and carry bytes both ways.
    let dir = std::env::temp_dir().join(format!("enclave-peekhs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let ca_paths = enclave_ca::ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&ca_paths.0).expect("read ca");
    let issuer = issuer_paths(&dir, &["o.test"]);
    let (leaf_pem, key_pem) = enclave_ca::issue_leaf(&issuer, "o.test").expect("leaf");
    let server_config = test_server_config(&leaf_pem, &key_pem);

    let (server_side, client_side) = tcp_pair();
    server_side
        .set_read_timeout(Some(Duration::from_secs(5)))
        .ok();
    let ca_clone = ca_pem.clone();
    let client_thread = std::thread::spawn(move || {
        let config = test_client_config(&ca_clone);
        let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
        let conn = rustls::ClientConnection::new(config, name).expect("client conn");
        let mut tls = drive_client_handshake(conn, client_side);
        tls.write_all(b"ping").expect("write");
        tls.flush().expect("flush");
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).expect("read");
        reply
    });

    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();
    let (peeked, prefix) = peek_client(&server_side, peer).expect("peek decides");
    match &peeked {
        Peeked::Tls(hello) => assert_eq!(hello.sni.as_deref(), Some("o.test")),
        other => panic!("must peek TLS, got {other:?}"),
    }
    assert!(!prefix.is_empty(), "peek must consume the flight");
    let mut server_conn = rustls::ServerConnection::new(server_config).expect("server conn");
    server_conn
        .read_tls(&mut &prefix[..])
        .expect("prefix feeds");
    // Same order as the intercept client leg: process the peeked
    // flight before the first socket read, else both sides wait.
    server_conn.process_new_packets().expect("flight processes");
    let mut tls = drive_server_handshake(server_conn, server_side);
    let mut got = [0u8; 4];
    tls.read_exact(&mut got).expect("server read");
    assert_eq!(&got, b"ping");
    tls.write_all(b"pong").expect("server write");
    tls.flush().expect("flush");
    drop(tls);
    let reply = client_thread.join().expect("client");
    assert_eq!(&reply, b"pong");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mitm_bridge_filters_decrypted_requests_per_url() {
    use crate::intercept::TlsInterception;

    let dir = std::env::temp_dir().join(format!("enclave-mitm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let ca_paths = enclave_ca::ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&ca_paths.0).expect("read ca");
    let issuer = issuer_paths(&dir, &["o.test"]);
    let mut roots = rustls::RootCertStore::empty();
    let mut cursor = std::io::BufReader::new(ca_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<_, _>>()
        .expect("roots parse");
    roots.add_parsable_certificates(certs);
    let tls = TlsInterception::with_roots_for_test(issuer.clone(), roots).expect("interception");

    // Origin stub: real TLS (its own leaf), scripted HTTP, and a
    // transcript proving what arrived decrypted.
    let (origin_leaf, origin_key) = enclave_ca::issue_leaf(&issuer, "o.test").expect("origin leaf");
    let origin_config = test_server_config(&origin_leaf, &origin_key);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let origin_addr = listener.local_addr().expect("origin addr");
    let stub = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..4 {
            let (sock, _) = listener.accept().expect("accept");
            sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let server =
                rustls::ServerConnection::new(Arc::clone(&origin_config)).expect("session");
            let mut tls = drive_server_handshake(server, sock);
            let mut head = vec![0u8; 4096];
            // One head per connection (a denied request never
            // arrives; the timeout moves past it and the transcript
            // assert below proves the absence).
            tls.sock.set_read_timeout(Some(Duration::from_secs(2))).ok();
            match tls.read(&mut head) {
                Ok(n) => seen.extend_from_slice(&head[..n]),
                Err(_) => continue,
            }
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
            let _ = tls.flush();
        }
        seen
    });

    let (proxy, records) = test_proxy();
    let mut allow = raw_rule("files", RuleAction::Allow, &[], &[]);
    allow.urls = vec!["https://o.test/pub/**".to_string()];
    let workspace = workspace_policy_with(vec![allow]);
    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();

    // One MITM leg pair per request: dial the origin directly
    // (no netns in unit tests), handshake both sides, filter.
    // Origin-form and https absolute-form judge identically: the
    // scheme matches the proved transport on this leg.
    for target in [
        "/pub/a",
        "https://o.test/pub/a",
        "/secret/a",
        "https://o.test/secret/a",
    ] {
        let (mitm_side, client_side) = tcp_pair();
        let ca_pem = ca_pem.clone();
        let target = target.to_string();
        let want = target.clone();
        let client_thread = std::thread::spawn(move || {
            let config = test_client_config(&ca_pem);
            let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
            let conn = rustls::ClientConnection::new(config, name).expect("client conn");
            let mut tls = drive_client_handshake(conn, client_side);
            tls.write_all(
                format!("GET {target} HTTP/1.1\r\nHost: o.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .expect("write");
            let mut out = Vec::new();
            let mut chunk = vec![0u8; 4096];
            loop {
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&chunk[..n]),
                }
            }
            out
        });
        // MITM server leg with an issued leaf.
        let (chain, key) = tls.leaf_for("o.test").expect("leaf");
        let server_config = tls.server_config(chain, key).expect("server config");
        let server = rustls::ServerConnection::new(Arc::new(server_config)).expect("session");
        mitm_side
            .set_read_timeout(Some(Duration::from_secs(5)))
            .ok();
        let mut server = server;
        let mut mitm_side = mitm_side;
        while server.is_handshaking() {
            server.complete_io(&mut mitm_side).expect("mitm handshake");
        }
        // Upstream leg, verified against the fixture roots.
        let upstream_sock = TcpStream::connect(origin_addr).expect("dial origin");
        upstream_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .ok();
        let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
        let upstream_conn = rustls::ClientConnection::new(Arc::clone(tls.client_config()), name)
            .expect("upstream conn");
        let mut upstream_conn = upstream_conn;
        let mut upstream_sock = upstream_sock;
        while upstream_conn.is_handshaking() {
            upstream_conn
                .complete_io(&mut upstream_sock)
                .expect("upstream handshake");
        }
        let pump = FilterPump::new(
            Box::new(TlsServerStream {
                inner: rustls::StreamOwned::new(server, mitm_side),
            }),
            Box::new(TlsClientStream {
                inner: rustls::StreamOwned::new(upstream_conn, upstream_sock),
            }),
            Vec::new(),
            Duration::from_secs(5),
        );
        proxy.filter_loop(
            pump,
            &workspace,
            peer,
            origin_addr,
            enclave_netpolicy::url::RequestScheme::Https,
        );
        let out = client_thread.join().expect("client");
        let text = String::from_utf8_lossy(&out).into_owned();
        if want.contains("/pub/a") {
            assert!(text.contains("200 OK") && text.contains("hi"), "{text}");
        } else {
            assert!(text.contains("403"), "{text}");
        }
    }
    let seen = stub.join().expect("stub");
    let seen = String::from_utf8_lossy(&seen).into_owned();
    assert!(seen.contains("GET /pub/a"), "{seen}");
    assert!(seen.contains("GET https://o.test/pub/a"), "{seen}");
    assert!(
        !seen.contains("/secret/a"),
        "denied request reached origin: {seen}"
    );
    // T4 records carry the https URLs, one per judged request.
    let records: Vec<_> = (0..4)
        .map(|_| {
            records
                .recv_timeout(Duration::from_secs(5))
                .expect("record")
        })
        .collect();
    let allows = records
        .iter()
        .filter(|record| record.verdict == RecordVerdict::Allow)
        .collect::<Vec<_>>();
    let denies = records
        .iter()
        .filter(|record| record.verdict == RecordVerdict::Deny)
        .collect::<Vec<_>>();
    assert_eq!(allows.len(), 2);
    assert_eq!(denies.len(), 2);
    for record in &allows {
        assert_eq!(record.url.as_deref(), Some("https://o.test/pub/a"));
    }
    for record in &denies {
        assert_eq!(record.url.as_deref(), Some("https://o.test/secret/a"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn t4_scopes_covered_hosts_to_their_url_rules() {
    // A connection-level server rule (domains plus a covering
    // CIDR) beside a URL-only files rule. The CIDR must
    // not grant paths the URL rule does not cover: /pub/a relays,
    // /secret/a 403s, and the origin never sees the denied path.
    let (proxy, records) = test_proxy();
    let server = raw_rule(
        "server",
        RuleAction::Allow,
        &["server.test"],
        &["10.200.0.0/24"],
    );
    let mut files = raw_rule("files", RuleAction::Allow, &[], &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let workspace = workspace_policy_with(vec![server, files]);
    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();
    let original: SocketAddr = "10.200.0.2:80".parse().unwrap();
    let run = |target: &str| {
        let (client_side, mut test) = tcp_pair();
        let (upstream_side, stub_end) = tcp_pair();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_task = std::sync::Arc::clone(&seen);
        let stub = std::thread::spawn(move || {
            let mut stub = stub_end;
            let mut buf = vec![0u8; 4096];
            // One request per run; the denied run sends none, so a
            // read timeout there is the expected silence.
            stub.set_read_timeout(Some(Duration::from_secs(2))).ok();
            if let Ok(n) = stub.read(&mut buf) {
                seen_task.lock().unwrap().extend_from_slice(&buf[..n]);
                let _ = stub.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood\n",
                );
            }
        });
        let pump = FilterPump::new(
            Box::new(client_side),
            Box::new(upstream_side),
            Vec::new(),
            Duration::from_secs(5),
        );
        test.write_all(
            format!("GET {target} HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("write");
        proxy.filter_loop(pump, &workspace, peer, original, RequestScheme::Http);
        let mut back = Vec::new();
        test.read_to_end(&mut back).ok();
        stub.join().ok();
        let seen = seen.lock().unwrap().clone();
        (
            String::from_utf8_lossy(&back).into_owned(),
            String::from_utf8_lossy(&seen).into_owned(),
        )
    };
    let (back, seen) = run("/pub/a");
    assert!(
        back.contains("200 OK") && back.contains("good"),
        "covered path must relay: {back:?}"
    );
    assert!(
        seen.contains("GET /pub/a"),
        "origin must see the relay: {seen:?}"
    );
    let record = records
        .recv_timeout(Duration::from_secs(5))
        .expect("record");
    assert_eq!(record.tier, Tier::T4);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.rule_id.as_deref(), Some("files"));
    assert_eq!(record.url.as_deref(), Some("http://files.test/pub/a"));

    let (back, seen) = run("/secret/a");
    assert!(
        back.contains("403") && back.contains("Blocked by Enclave"),
        "uncovered path must 403: {back:?}"
    );
    assert!(
        !seen.contains("/secret/a"),
        "denied request reached origin: {seen:?}"
    );
    let record = records
        .recv_timeout(Duration::from_secs(5))
        .expect("record");
    assert_eq!(record.tier, Tier::T4);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.url.as_deref(), Some("http://files.test/secret/a"));
}

#[test]
fn transparent_connect_is_rejected_like_unknown_bytes() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule("web", RuleAction::Allow, &["example.com"], &[])],
    );
    let request = Peeked::Http(enclave_netpolicy::peek::HttpRequestLine {
        method: "CONNECT".to_string(),
        target: "example.com:443".to_string(),
        host: Some("example.com".to_string()),
    });
    let denied = decide_connection(&policy, false, &request, &dst("93.184.216.34"), &EmptyLists);
    assert!(matches!(denied.verdict, T3Verdict::Deny(DenyHow::Reset)));
    assert_eq!(denied.record, RecordVerdict::Deny);
    assert_eq!(denied.reason, Reason::UnknownProtocol);
    assert_eq!(denied.method.as_deref(), Some("CONNECT"));
}
