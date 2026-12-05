//! N6 latency harness: in-process decision budgets without spawn
//! overhead. Each case warms up, times a batch, and asserts the p99
//! stays under a millisecond-scale budget (orders past measured
//! time, so only genuine regressions trip it). Run with
//! `-- --nocapture` to see the full report.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
use enclave_netpolicy::decide::{collapse_with_answers, decide, request_ctx, EmptyLists};
use enclave_netpolicy::policy::{
    AdminFlags, DefaultAction, DnsPolicy, Layer, Mode, QuicPolicy, RawIngressPolicy,
    RawLayerDocument, ResponsePolicy, TlsPolicy,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};

struct Report {
    name: &'static str,
    iters: usize,
    p50: Duration,
    p99: Duration,
    max: Duration,
}

fn measure(name: &'static str, iters: usize, budget: Duration, mut f: impl FnMut()) -> Report {
    for _ in 0..iters.min(1000) {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    let report = Report {
        name,
        iters,
        p50: samples[samples.len() / 2],
        p99: samples[samples.len() * 99 / 100],
        max: samples[samples.len() - 1],
    };
    eprintln!(
        "perf {:<28} iters={:<6} p50={:>8?} p99={:>8?} max={:>8?} budget={:?}",
        report.name, report.iters, report.p50, report.p99, report.max, budget
    );
    assert!(
        report.p99 < budget,
        "{} p99 {:?} exceeds {:?}",
        name,
        report.p99,
        budget
    );
    report
}

fn raw_rule(id: &str, action: Action) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action,
        domains: Vec::new(),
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

fn fixture_policy() -> enclave_netpolicy::policy::Policy {
    let mut server = raw_rule("server", Action::Allow);
    server.domains = vec!["server.test".to_string(), "*.svc.test".to_string()];
    server.cidrs = vec!["10.200.0.0/24".to_string()];
    let mut files = raw_rule("files", Action::Allow);
    files.urls = vec!["https://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let mut blocked = raw_rule("blocked", Action::Deny);
    blocked.domains = vec!["evil.test".to_string()];
    blocked.cidrs = vec!["203.0.113.0/24".to_string()];
    let bundle = RawPolicyBundle {
        layers: BTreeMap::from([(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![server, files, blocked],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        )]),
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Url,
        dns: DnsPolicy::default(),
        response: ResponsePolicy::default(),
        quic: QuicPolicy::default(),
        tls: TlsPolicy::default(),
    };
    compile(bundle, AdminFlags::default())
        .expect("fixture compiles")
        .policy
}

fn client_hello(sni: &str) -> Vec<u8> {
    let mut entry = vec![0x00];
    entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    entry.extend_from_slice(sni.as_bytes());
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&list);
    let mut hello = vec![0x03, 0x03];
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0x00);
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let mut body = vec![0x01];
    let length = hello.len() as u32;
    body.extend_from_slice(&length.to_be_bytes()[1..]);
    body.extend_from_slice(&hello);
    let mut packet = vec![0x16, 0x03, 0x01];
    packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
    packet.extend_from_slice(&body);
    packet
}

#[test]
fn decision_latencies_stay_submillisecond() {
    let policy = fixture_policy();
    let lists = EmptyLists;
    let ms = Duration::from_millis(1);

    measure("decide/t2-name", 20_000, ms, || {
        let ctx = request_ctx("server.test", None, None, None, None).expect("ctx");
        let _ = decide(&policy, &ctx, &lists);
    });
    measure("decide/t1-ip-port", 20_000, ms, || {
        let ctx = request_ctx("10.200.0.9", None, Some(443), None, Some("t1")).expect("ctx");
        let _ = decide(&policy, &ctx, &lists);
    });
    measure("decide/t3-name-ip", 20_000, ms, || {
        let ctx = request_ctx(
            "server.test",
            None,
            Some(443),
            Some("10.200.0.9".parse().unwrap()),
            Some("t3"),
        )
        .expect("ctx");
        let _ = decide(&policy, &ctx, &lists);
    });
    measure("decide/t4-url-method", 20_000, ms, || {
        let ctx =
            request_ctx("https://files.test/pub/a", Some("GET"), None, None, None).expect("ctx");
        let _ = decide(&policy, &ctx, &lists);
    });
    measure("decide/collapse", 10_000, ms, || {
        let ctx = request_ctx("server.test", None, None, None, None).expect("ctx");
        let addrs = ["10.200.0.9".parse().unwrap()];
        let _ = collapse_with_answers(&policy, &ctx, &addrs, &lists);
    });
}

#[test]
fn peek_and_url_latencies_stay_tight() {
    let hello = client_hello("files.test");
    let head = b"GET /pub/a HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n";
    let garbage = b"\x99\x02bad-bytes-that-match-nothing-at-all";
    let budget = Duration::from_micros(500);

    measure("peek/tls-hello", 20_000, budget, || {
        let _ = enclave_netpolicy::peek::peek(&hello);
    });
    measure("peek/http-head", 20_000, budget, || {
        let _ = enclave_netpolicy::peek::peek(head);
    });
    measure("peek/invalid", 20_000, budget, || {
        let _ = enclave_netpolicy::peek::peek(garbage);
    });

    let pattern =
        enclave_netpolicy::url::UrlPattern::parse("https://files.test/pub/**").expect("pattern");
    measure("url/parse", 20_000, budget, || {
        let _ = enclave_netpolicy::url::RequestUrl::parse("https://files.test/pub/a?x=1");
    });
    let request =
        enclave_netpolicy::url::RequestUrl::parse("https://files.test/pub/a").expect("request");
    measure("url/match", 20_000, budget, || {
        let _ = pattern.matches_normalized(&request);
    });
}
