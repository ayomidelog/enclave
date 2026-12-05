//! New-model apply end to end (N1 acceptance backbone).
//!
//! Fully hermetic: no internet needed. A fake upstream answers one name
//! for the policy resolver, and sibling workspaces are L2-isolated by
//! design, so all traffic assertions target the resolver and the packet
//! counters: the test proves resolution-gated admission, live narrowing
//! with flow revocation, and restart persistence without leaving the host.
//!
//! A workspace `app` gets a default-deny document allowing `svc.test`
//! (answered by the fake upstream with the `server` workspace's IP): the
//! name resolves and its address lands attributed in the rule's T1 set,
//! other names fail closed, and narrowing the document cuts the live
//! flows while the decision log records both verdicts.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use enclave_client::Client;
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::{
    DefaultAction, DnsPolicy, Layer, Mode, OnDeny, RawCeiling, RawIngressPolicy, RawLayerDocument,
    TlsPolicy,
};
use enclave_netpolicy::rule::{Action, EnforcementLevel, RawRule};
use serde_json::json;

use super::support::{ensure_tlsprobe, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

/// Fake upstream address: loopback, off the beaten path of stub resolvers.
const FAKE_UPSTREAM: &str = "127.0.0.2";
const FAKE_NAME: &str = "svc.test";
/// A name the fake answers with public IP space (no rebinding trip).
const PUB_NAME: &str = "pub.test";
const PUB_ADDR: &str = "8.8.8.8";

fn netd_binary() -> String {
    let path = env!("CARGO_BIN_EXE_enclave-netd");
    assert!(
        std::path::Path::new(path).is_file(),
        "enclave-netd binary missing at {path}"
    );
    path.to_string()
}

fn exec_in(client: &Client, workspace: &str, argv: &[&str]) -> (bool, String) {
    let response: serde_json::Value = client
        .post(
            &format!("/v1/sandboxes/netpol/workspaces/{workspace}/exec"),
            Some(&json!({ "argv": argv })),
        )
        .expect("exec");
    let mut output = String::new();
    for key in ["stdout_base64", "stderr_base64"] {
        if let Some(encoded) = response[key].as_str() {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                output.push_str(&String::from_utf8_lossy(&decoded));
            }
        }
    }
    (response["exit_code"].as_i64().unwrap_or(-1) == 0, output)
}

/// Store a policy document through the daemon so `netd` supervision stays
/// in the daemon process: driving the setter in this process would fork a
/// second supervisor and fight the daemon over the bridge socket.
fn set_policy(client: &Client, bundle: &RawPolicyBundle) -> serde_json::Value {
    client
        .put(
            "/v1/sandboxes/netpol/workspaces/app/network",
            Some(&json!({ "policy": bundle })),
        )
        .expect("set policy")
}

fn allow_bundle(domain: &str, upstream: std::net::IpAddr, lan: &str) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: vec![RawRule {
                id: Some("web".to_string()),
                action: Action::Allow,
                domains: vec![domain.to_string()],
                urls: Vec::new(),
                // The answer is workspace-RFC1918, so the rule names the
                // range explicitly: the rebinding exception path.
                cidrs: vec![lan.to_string()],
                ports: Vec::new(),
                protocol: None,
                methods: Vec::new(),
                enforcement: None,
                comment: None,
                expires_at: None,
                labels: BTreeMap::new(),
            }],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Ip,
        dns: DnsPolicy {
            upstream: vec![upstream],
            ..DnsPolicy::default()
        },
        response: Default::default(),
        quic: Default::default(),
        tls: Default::default(),
    }
}

fn raw_allow_rule(id: &str, domains: &[&str], cidrs: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: enclave_netpolicy::rule::Action::Allow,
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

fn raw_deny_rule(id: &str, domains: &[&str]) -> RawRule {
    RawRule {
        id: Some(id.to_string()),
        action: enclave_netpolicy::rule::Action::Deny,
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

fn deny_all_bundle() -> RawPolicyBundle {
    deny_all_bundle_with_ingress(RawIngressPolicy::default())
}

fn deny_all_bundle_with_ingress(ingress: RawIngressPolicy) -> RawPolicyBundle {
    let mut layers = BTreeMap::new();
    layers.insert(
        Layer::Workspace,
        RawLayerDocument {
            default: Some(DefaultAction::Deny),
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress,
        },
    );
    RawPolicyBundle {
        layers,
        mode: Mode::Enforce,
        enforcement: EnforcementLevel::Ip,
        // Later generations re-admit the name, so the resolver must keep
        // pointing at the fake upstream rather than real DNS.
        dns: DnsPolicy {
            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
            ..DnsPolicy::default()
        },
        response: Default::default(),
        quic: Default::default(),
        tls: Default::default(),
    }
}

fn extract_address(nslookup: &str) -> String {
    // The first "Address:" line names the server (with a port suffix);
    // answers follow their "Name:" line.
    let mut past_name = false;
    nslookup
        .lines()
        .find_map(|line| {
            let stripped = line.trim_start();
            if stripped.starts_with("Name:") {
                past_name = true;
                return None;
            }
            if past_name {
                stripped
                    .strip_prefix("Address:")
                    .map(|addr| addr.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("an answer address in:\n{nslookup}"))
}

/// A fake upstream answering A queries: the policy name gets `answer`
/// (workspace-RFC1918, exercising the rebinding path), listed extras get
/// theirs, and every other name gets `public_answer`. Runs until `stop`
/// flips.
struct FakeUpstream {
    stop: Arc<AtomicBool>,
    queries: Arc<std::sync::atomic::AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeUpstream {
    fn start(
        answer: std::net::Ipv4Addr,
        public_answer: std::net::Ipv4Addr,
        extras: Vec<(String, std::net::Ipv4Addr)>,
        cnames: Vec<(String, String, std::net::Ipv4Addr)>,
    ) -> Self {
        let socket = UdpSocket::bind((FAKE_UPSTREAM, 53)).expect("bind fake upstream");
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("timeout");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&queries);
        let thread = std::thread::spawn(move || {
            let mut buffer = vec![0u8; 512];
            while !flag.load(Ordering::Relaxed) {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                count.fetch_add(1, Ordering::Relaxed);
                if length < 12 {
                    continue;
                }
                // Question end: walk the labels, then type/class.
                let mut end = 12usize;
                while end < length && buffer[end] != 0 {
                    let label = buffer[end] as usize;
                    end += 1 + label;
                }
                end += 5;
                if end > length {
                    continue;
                }
                let qtype = u16::from_be_bytes([buffer[end - 4], buffer[end - 3]]);
                // Decode the QNAME (lowercased, trailing dot) to pick the
                // answer address; the bounds were validated above.
                let question = &buffer[12..end - 5];
                let mut qname = Vec::new();
                let mut at = 0usize;
                while at < question.len() && question[at] != 0 {
                    let length = question[at] as usize;
                    at += 1;
                    if at + length > question.len() {
                        break;
                    }
                    qname.extend(
                        question[at..at + length]
                            .iter()
                            .map(|b| b.to_ascii_lowercase()),
                    );
                    qname.push(b'.');
                    at += length;
                }
                let wanted = format!("{FAKE_NAME}.").into_bytes();
                let alias = cnames
                    .iter()
                    .find(|(name, _, _)| qname == format!("{name}.").into_bytes())
                    .cloned();
                let ip = if qname == wanted {
                    answer
                } else if let Some(extra) = extras
                    .iter()
                    .find(|(name, _)| qname == format!("{name}.").into_bytes())
                {
                    extra.1
                } else {
                    public_answer
                };
                let mut response = Vec::from(&buffer[..2]);
                response.extend_from_slice(&[0x81, 0x80, 0x00, 0x01]);
                if qtype == 1 {
                    if let Some((_, target, target_ip)) = alias {
                        // CNAME plus its target address in one answer.
                        response.extend_from_slice(&[0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
                        response.extend_from_slice(&buffer[12..end]);
                        response.extend_from_slice(&buffer[12..end - 4]);
                        response.extend_from_slice(&[0x00, 0x05, 0x00, 0x01]);
                        let mut encoded = Vec::new();
                        for label in target.split('.') {
                            encoded.push(label.len() as u8);
                            encoded.extend_from_slice(label.as_bytes());
                        }
                        encoded.push(0);
                        response.extend_from_slice(&(60u32.to_be_bytes()));
                        response.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
                        response.extend_from_slice(&encoded);
                        response.extend_from_slice(&encoded);
                        response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
                        response.extend_from_slice(&60u32.to_be_bytes());
                        response.extend_from_slice(&[0x00, 0x04]);
                        response.extend_from_slice(&target_ip.octets());
                        let _ = socket.send_to(&response, peer);
                        continue;
                    }
                    response.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                    response.extend_from_slice(&buffer[12..end]);
                    response.extend_from_slice(&buffer[12..end - 4]);
                    response.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
                    response.extend_from_slice(&60u32.to_be_bytes());
                    response.extend_from_slice(&[0x00, 0x04]);
                    response.extend_from_slice(&ip.octets());
                } else if qtype == 28 {
                    // AAAA answers exist so suppression is observable: a
                    // forwarder leak would surface this address.
                    response.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                    response.extend_from_slice(&buffer[12..end]);
                    response.extend_from_slice(&buffer[12..end - 4]);
                    response.extend_from_slice(&[0x00, 0x1c, 0x00, 0x01]);
                    response.extend_from_slice(&60u32.to_be_bytes());
                    response.extend_from_slice(&[0x00, 0x10]);
                    response.extend_from_slice(&[
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ]);
                } else {
                    response.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
                    response.extend_from_slice(&buffer[12..end]);
                }
                let _ = socket.send_to(&response, peer);
            }
        });
        Self {
            stop,
            queries,
            thread: Some(thread),
        }
    }

    fn query_count(&self) -> usize {
        self.queries.load(Ordering::Relaxed)
    }
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A TCP echo server on the bridge gateway: reads a first chunk, writes
/// it back, and closes, so proxied bytes prove the round trip. Runs
/// until dropped.
struct EchoServer {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl EchoServer {
    fn start(ports: &[u16]) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for port in ports {
            let listener = std::net::TcpListener::bind(("10.200.0.1", *port))
                .expect("bind echo server on the gateway");
            listener.set_nonblocking(true).expect("echo nonblocking");
            let flag = Arc::clone(&stop);
            threads.push(std::thread::spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    };
                    // One read, then echo and close: the test payloads
                    // fit a single packet, and waiting for more
                    // would burn the timeout on every case.
                    stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                    let mut buffer = vec![0u8; 8192];
                    if let Ok(n) = stream.read(&mut buffer) {
                        let _ = stream.write_all(&buffer[..n]);
                    }
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
            }));
        }
        Self { stop, threads }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// An upstream that accepts and then holds silently: the splice idles
/// until the proxy's idle timeout fires. Held sockets close after a
/// bounded nap; the thread is detached (test-scoped).
struct IdleStub {
    stop: Arc<AtomicBool>,
}

impl IdleStub {
    fn start(port: u16) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let listener = std::net::TcpListener::bind(("10.200.0.1", port)).expect("bind idle stub");
        listener.set_nonblocking(true).expect("idle nonblocking");
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                let Ok((stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(10));
                    drop(stream);
                });
            }
        });
        Self { stop }
    }
}

impl Drop for IdleStub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A minimal redirector: every request gets a 302 to `target`, so hop
/// two resolves and connects fresh (B15). Test-scoped like the echo.
struct MiniRedirect {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MiniRedirect {
    fn start(ip: &str, port: u16, target: &str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let listener = std::net::TcpListener::bind((ip, port)).expect("bind redirector");
        listener
            .set_nonblocking(true)
            .expect("redirect nonblocking");
        let flag = Arc::clone(&stop);
        let body = format!(
            "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let thread = std::thread::spawn(move || {
            let mut buffer = vec![0u8; 4096];
            while !flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(body.as_bytes());
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for MiniRedirect {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Minisign vectors for the feed E2E (key `RWSF9LoKT2...`, generated
/// once with the minisign CLI; ed25519 signatures are deterministic).
const FEED_KEY_B64: &str = "RWSF9LoKT2+G62LQNX+4jQCQjo7N5+mQ7RETEodKeVSS0rkJp0hPqSka";
const FEED_V1: &str = "evil.test\n";
const FEED_SIG_V1: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G6yefh/nPt2lc8rjCWM3+v/dbjui4PrIM/aKf36CVVe8fxMIMwTFEUAjdSg6ax6y3MdoE+OsITTaNEpPz6qwhBwA=\ntrusted comment: timestamp:1796434308\tfile:feed.txt\thashed\nRDllGi/slS+iDCmC1652gQn1QSWoXwDLEwWb186gTtOpSBaOUtN/WOp+YMPwYJkTHxb4MHaaAuomjBCP4M1MAA==\n";
const FEED_V2: &str = "evil.test\ntracker.test\n";
const FEED_SIG_V2: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G634lZQwvYGY1ZNfEx2An0Pak3j6gtVzdAZ0/WB5U7vjVwJmPAFoVphx3+qwjtrekRLc/vcy1HZA52NwGWHrSigQ=\ntrusted comment: timestamp:1796434317\tfile:feed2.txt\thashed\n5VcvXd3ylRydKE3jwiqFFKXi8bc4HtZo1aHDh+/J8G9fiiB9bO6FspYiNODQaBO0UhaPlfEwTTsOFrsDxWqqDg==\n";
const FEED_EMPTY_SIG: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G62ETVNyapngu+8DMA0heq4wJLp6F8uCUQwZMlZ1220QK4dtWRi3Ls1owlcfFcKrYZ28Icq31hzWMZtERWdGtcQE=\ntrusted comment: timestamp:1796434891\tfile:empty.txt\thashed\nA7YhS61VBrivSMeoX92JRcBULN6vkYMbC2zUghJQLiEH2ZFBOEiHQuLlVcKjdh3n81DavT82emN3TnCEpyF8Cg==\n";

/// A mutable feed origin: serves `/feed.txt` (+ etag/304) and
/// `/feed.txt.minisig` from memory so the test can publish, poison,
/// and shrink the feed mid-run.
struct FeedOrigin {
    addr: std::net::SocketAddr,
    body: Arc<std::sync::Mutex<String>>,
    sig: Arc<std::sync::Mutex<String>>,
    etag: Arc<std::sync::Mutex<String>>,
}

impl FeedOrigin {
    fn start(body: &str, sig: &str) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind feed origin");
        let addr = listener.local_addr().expect("origin addr");
        listener.set_nonblocking(true).expect("origin nonblocking");
        let body = Arc::new(std::sync::Mutex::new(body.to_string()));
        let sig = Arc::new(std::sync::Mutex::new(sig.to_string()));
        let etag = Arc::new(std::sync::Mutex::new("\"v1\"".to_string()));
        let (body_task, sig_task, etag_task) =
            (Arc::clone(&body), Arc::clone(&sig), Arc::clone(&etag));
        std::thread::spawn(move || {
            let mut head = vec![0u8; 4096];
            loop {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let Ok(n) = stream.read(&mut head) else {
                    continue;
                };
                let head = String::from_utf8_lossy(&head[..n]).into_owned();
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let tag = etag_task.lock().unwrap().clone();
                let payload = if path == "/feed.txt" {
                    Some(body_task.lock().unwrap().clone())
                } else if path == "/feed.txt.minisig" {
                    Some(sig_task.lock().unwrap().clone())
                } else {
                    None
                };
                let response = match payload {
                    None => "HTTP/1.0 404 nope\r\nContent-Length: 0\r\n\r\n".to_string(),
                    Some(_)
                        if path == "/feed.txt"
                            && head.to_ascii_lowercase().contains(&format!(
                                "if-none-match: {}",
                                tag.to_ascii_lowercase()
                            )) =>
                    {
                        format!(
                            "HTTP/1.0 304 Not Modified\r\nETag: {tag}\r\nContent-Length: 0\r\n\r\n"
                        )
                    }
                    Some(text) => {
                        format!(
                            "HTTP/1.0 200 OK\r\nETag: {tag}\r\nContent-Length: {}\r\n\r\n{}",
                            text.len(),
                            text
                        )
                    }
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            addr,
            body,
            sig,
            etag,
        }
    }

    fn publish(&self, body: &str, sig: &str, etag: &str) {
        *self.body.lock().unwrap() = body.to_string();
        *self.sig.lock().unwrap() = sig.to_string();
        *self.etag.lock().unwrap() = etag.to_string();
    }

    fn url(&self) -> String {
        format!("http://{}/feed.txt", self.addr)
    }
}

/// A TLS origin on the bridge, port 443, presenting a leaf for
/// `files.test` issued by the Enclave CA itself (so the MITM's
/// upstream leg verifies it through `ENCLAVE_EXTRA_ROOTS`). Records
/// every decrypted request target it sees, proving what the filter
/// forwarded versus denied.
struct TlsOrigin {
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

impl TlsOrigin {
    fn start(state: &std::path::Path) -> Self {
        let ca_paths = (
            state.join("network").join("ca.crt"),
            state.join("network").join("ca.key"),
        );
        Self::start_on(&ca_paths, "10.200.0.2", 443)
    }

    /// An origin on `ip`:`port` with a leaf from `ca_paths`: a
    /// foreign CA's leaf fails the proxy's upstream verification.
    fn start_on(ca_paths: &(std::path::PathBuf, std::path::PathBuf), ip: &str, port: u16) -> Self {
        let (leaf_pem, key_pem) =
            enclave_ca::issue_leaf(ca_paths, "files.test").expect("origin leaf");
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut cert_cursor = std::io::BufReader::new(leaf_pem.as_bytes());
        let chain: Vec<_> = rustls_pemfile::certs(&mut cert_cursor)
            .collect::<Result<_, _>>()
            .expect("chain parses");
        let mut key_cursor = std::io::BufReader::new(key_pem.as_bytes());
        let key = rustls_pemfile::private_key(&mut key_cursor)
            .expect("key parses")
            .expect("key present");
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("single cert");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = std::sync::Arc::new(config);
        let listener = std::net::TcpListener::bind((ip, port)).expect("bind tls origin");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_task = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let config = std::sync::Arc::clone(&config);
                let seen = Arc::clone(&seen_task);
                std::thread::spawn(move || {
                    let mut sock = stream;
                    sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
                    let mut conn = rustls::ServerConnection::new(config).expect("server conn");
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut sock).is_err() {
                            return;
                        }
                    }
                    let mut tls = rustls::StreamOwned::new(conn, sock);
                    tls.sock
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .ok();
                    let mut buffered = Vec::new();
                    let mut chunk = vec![0u8; 4096];
                    // MiniOrigin parity: serve every head on the
                    // connection, keep-alive unless the request asked to
                    // close (then respond first, like a real origin).
                    loop {
                        let end = buffered
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .map(|pos| pos + 4);
                        let Some(end) = end else {
                            match tls.read(&mut chunk) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    buffered.extend_from_slice(&chunk[..n]);
                                    continue;
                                }
                            };
                        };
                        let head = String::from_utf8_lossy(&buffered[..end]).into_owned();
                        buffered.drain(..end);
                        let target = head
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();
                        seen.lock().unwrap().push(target.clone());
                        let body = if target.starts_with("/pub/") {
                            "good\n"
                        } else {
                            "classified\n"
                        };
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        if tls.write_all(response.as_bytes()).is_err() {
                            return;
                        }
                        if head.to_ascii_lowercase().contains("connection: close") {
                            return;
                        }
                    }
                });
            }
        });
        Self { seen }
    }

    fn saw(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// A keep-alive HTTP origin on the bridge, port 80: serves /pub/**
/// with 200 and everything else with 404, so the only way to see a
/// 403 is the T4 filter denying first. Binds netd's bridge address
/// (the echo server holds the gateway's :80 for the whole test).
const ORIGIN_IP: &str = "10.200.0.2";
struct MiniOrigin;

impl MiniOrigin {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind((ORIGIN_IP, 80)).expect("bind origin");
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = stream;
                    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
                    let mut buffered = Vec::new();
                    let mut chunk = vec![0u8; 4096];
                    loop {
                        let end = buffered
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .map(|pos| pos + 4);
                        let Some(end) = end else {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    buffered.extend_from_slice(&chunk[..n]);
                                    continue;
                                }
                            };
                        };
                        let head = String::from_utf8_lossy(&buffered[..end]).into_owned();
                        buffered.drain(..end);
                        let target = head
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let (status, body) = if target.starts_with("/pub/") {
                            ("200 OK", "good\n")
                        } else if target.starts_with("/secret/") {
                            ("200 OK", "classified\n")
                        } else {
                            ("404 nope", "missing\n")
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        if stream.write_all(response.as_bytes()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self
    }
}

/// One TLS record wrapping a ClientHello offering `sni`, for piping
/// through `nc` at a proxied port.
fn client_hello_bytes(sni: Option<&str>, ech: bool) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = sni {
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&list);
    }
    if ech {
        extensions.extend_from_slice(&0xfe0du16.to_be_bytes());
        extensions.extend_from_slice(&[0x00, 0x02, 0x00, 0x01]);
    }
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

/// Shell `printf` octal escapes for `bytes`, safe to embed in a
/// single-quoted format string (`%` doubled so it cannot format).
fn printf_escapes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if *byte == b'%' {
                "%%".to_string()
            } else {
                format!("\\{byte:03o}")
            }
        })
        .collect()
}

/// Registry view of one workspace: just the fields the test needs.
fn workspace_record(state: &std::path::Path, name: &str) -> (String, u32) {
    let registry: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(state.join("registry.json")).expect("read registry"),
    )
    .expect("parse registry");
    let sandboxes = registry["sandboxes"].as_object().expect("sandboxes");
    for sandbox in sandboxes.values() {
        for workspace in sandbox["workspaces"]
            .as_object()
            .expect("workspaces")
            .values()
        {
            if workspace["name"] == name {
                return (
                    workspace["assigned_ip"].as_str().expect("ip").to_string(),
                    workspace["runtime_pid"].as_u64().expect("pid") as u32,
                );
            }
        }
    }
    panic!("workspace {name} missing from registry");
}

fn workspace_dir(state: &std::path::Path, name: &str) -> std::path::PathBuf {
    let registry: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(state.join("registry.json")).expect("read registry"),
    )
    .expect("parse registry");
    for sandbox in registry["sandboxes"]
        .as_object()
        .expect("sandboxes")
        .values()
    {
        for workspace in sandbox["workspaces"]
            .as_object()
            .expect("workspaces")
            .values()
        {
            if workspace["name"] == name {
                return workspace["workspace_path"]
                    .as_str()
                    .expect("workspace path")
                    .into();
            }
        }
    }
    panic!("workspace {name} missing from registry");
}

fn nft_json(pid: u32, args: &[&str]) -> Option<serde_json::Value> {
    let pid_text = pid.to_string();
    let mut full = vec!["-t", pid_text.as_str(), "-n", "nft", "--json"];
    full.extend(args.iter());
    let output = std::process::Command::new("nsenter")
        .args(&full)
        .output()
        .expect("nsenter nft");
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

/// Sum of a verdict tag's packet counters across the egress chain.
fn chain_counters(pid: u32, tag: &str) -> u64 {
    let Some(rendered) = nft_json(pid, &["list", "chain", "inet", "enclave_ws", "enclave_out"])
    else {
        return 0;
    };
    let mut total = 0;
    for entry in rendered["nftables"].as_array().cloned().unwrap_or_default() {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        if rule.get("comment").and_then(|c| c.as_str()) != Some(tag) {
            continue;
        }
        for expr in rule
            .get("expr")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default()
        {
            if let Some(packets) = expr
                .get("counter")
                .and_then(|c| c.get("packets"))
                .and_then(|p| p.as_u64())
            {
                total += packets;
            }
        }
    }
    total
}

fn chain_deny_counters(pid: u32) -> u64 {
    chain_counters(pid, "enclave-deny")
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn policy_apply_enforces_allows_denies_and_narrows_flows() {
    if !root_only() {
        return;
    }
    let netd = netd_binary();
    let state = state_dir("enclave-int-netpolicy-apply");
    let socket_dir = state_dir("enclave-int-netpolicy-apply-socket");
    let tag = state
        .file_name()
        .expect("state dir name")
        .to_string_lossy()
        .to_string();
    prepare_cached_rootfs(&state, "bookworm");
    ensure_tlsprobe(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    // The MITM origin chains to the Enclave CA itself, so netd
    // verifies upstream legs against it as an extra root.
    let extra_roots = state.join("network").join("ca.crt");
    daemon.start_with_env(
        &[
            ("ENCLAVE_NETD_BIN", netd.as_str()),
            (
                "ENCLAVE_EXTRA_ROOTS",
                extra_roots.to_str().expect("ca path"),
            ),
        ],
        &[],
    );
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/netpol",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/netpol/workspaces/app", Some(&json!({})))
        .expect("ensure app");
    client
        .put("/v1/sandboxes/netpol/workspaces/server", Some(&json!({})))
        .expect("ensure server");

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (server_ip, _) = workspace_record(&state, "server");
        let (app_ip, app_pid) = workspace_record(&state, "app");
        assert_ne!(server_ip, app_ip);
        let upstream = FakeUpstream::start(
            server_ip.parse().expect("server ip"),
            "8.8.8.8".parse().expect("public ip"),
            vec![
                (
                    "tls.test".to_string(),
                    "10.200.0.1".parse().expect("bridge"),
                ),
                (
                    "server.test".to_string(),
                    server_ip.parse().expect("server ip"),
                ),
                (
                    "redirect.test".to_string(),
                    "10.200.0.2".parse().expect("netd ip"),
                ),
                (
                    "dns.google".to_string(),
                    "203.0.113.9".parse().expect("doh ip"),
                ),
            ],
            vec![
                (
                    "cloaked.test".to_string(),
                    "tracker.test".to_string(),
                    "203.0.113.7".parse().expect("tracker ip"),
                ),
                (
                    "shroud.test".to_string(),
                    "dns.google".to_string(),
                    "203.0.113.10".parse().expect("cloaked doh ip"),
                ),
            ],
        );

        // Apply a default-deny document allowing the one name.
        let bundle = allow_bundle(FAKE_NAME, FAKE_UPSTREAM.parse().unwrap(), "10.200.0.0/24");
        let report = set_policy(&client, &bundle);
        assert_eq!(report["generation"], 1);
        // The platform disables v6 on the bridge and veth pair, so the
        // live probe reports no v6 egress for the namespace.
        assert_eq!(report["ipv6_egress"], false);
        assert_eq!(report["backend"], "nft");

        // The name resolves through the policy resolver to the server...
        let (ok, output) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(ok, "allowed name must resolve: {output}");
        assert_eq!(extract_address(&output), server_ip);
        // ...its address lands in the rule's T1 set with attribution...
        let listed = nft_json(
            app_pid,
            &["list", "set", "inet", "enclave_ws", "allowed_v4_0"],
        )
        .expect("rule set must exist after allow");
        let rendered = serde_json::to_string(&listed).expect("render");
        assert!(
            rendered.contains(&server_ip) && rendered.contains(FAKE_NAME),
            "insertion must land attributed: {rendered}"
        );
        // ...and unlisted names fail closed by collapse: the mixed
        // rule's CIDR is unknowable before resolution, so the name
        // decision forwards provisionally (upstream sees the query) and
        // the public answer collapses to NXDOMAIN with no T1 insert.
        let (denied_ok, denied) = exec_in(&client, "app", &["busybox", "nslookup", "evil.invalid"]);
        assert!(!denied_ok, "denied name must fail: {denied}");
        assert!(
            denied.contains("NXDOMAIN"),
            "collapse must NXDOMAIN: {denied}"
        );
        assert!(
            upstream.query_count() >= 2,
            "the collapse must forward first"
        );
        let listed = nft_json(
            app_pid,
            &["list", "set", "inet", "enclave_ws", "allowed_v4_0"],
        )
        .expect("rule set must exist after collapse");
        let rendered = serde_json::to_string(&listed).expect("render");
        assert!(
            !rendered.contains("8.8.8.8"),
            "collapsed answers must not insert: {rendered}"
        );
        // B18: without v6 egress, AAAA answers suppress to empty NOERROR
        // instead of leaking (or inserting) v6 addresses.
        let (_, v6_out) = exec_in(
            &client,
            "app",
            &["busybox", "nslookup", "-type=AAAA", FAKE_NAME],
        );
        let answer_lines = v6_out
            .lines()
            .filter(|line| line.trim_start().starts_with("Address:"))
            .count();
        assert_eq!(
            answer_lines, 1,
            "AAAA must suppress, server line only: {v6_out}"
        );
        assert!(
            !v6_out.contains("2001:db8"),
            "suppressed AAAA must not leak: {v6_out}"
        );

        // The log attributes both verdicts to the workspace and the rule.
        // Read from the shared JSONL file the daemon's ring spills: every
        // set went over HTTP, so the daemon supervises netd and ingests
        // its records here.
        let log_path = state.join("network").join("decisions.log");
        let mut entries = Vec::new();
        for line in std::fs::read_to_string(&log_path)
            .expect("read decision log")
            .lines()
        {
            if !line.trim().is_empty() {
                entries.push(serde_json::from_str::<serde_json::Value>(line).expect("log json"));
            }
        }
        assert!(
            entries.iter().any(|entry| entry["name"] == FAKE_NAME
                && entry["verdict"] == "allow"
                && entry["rule_id"] == "web"
                && entry["workspace"] == "app"),
            "allow must be logged with its rule: {entries:?}"
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry["name"] == "evil.invalid" && entry["verdict"] == "deny"),
            "deny must be logged: {entries:?}"
        );

        // T1 verdicts, read off the counters (sibling workspaces are
        // L2-isolated, so packets die at ARP after the filter accepts
        // them; the verdict is what this asserts). A SYN at the admitted
        // address must be accepted...
        let allowed_before = chain_counters(app_pid, "enclave-allow");
        exec_in(
            &client,
            "app",
            &[
                "sh",
                "-c",
                &format!("echo | busybox nc -w 2 {server_ip} 8080"),
            ],
        );
        assert!(
            chain_counters(app_pid, "enclave-allow") > allowed_before,
            "admitted SYN must be accepted by T1"
        );
        // ...while one at an unadmitted address is refused fast with RST,
        // never blackholed.
        let refused_at = std::time::Instant::now();
        let (still_open, _) = exec_in(
            &client,
            "app",
            &["sh", "-c", "echo | busybox nc -w 8 10.99.0.1 443"],
        );
        assert!(!still_open, "unadmitted address must refuse");
        assert!(
            refused_at.elapsed() < Duration::from_secs(5),
            "denials must reset, not drop: {:?}",
            refused_at.elapsed()
        );

        // Narrowing cuts the live flows and reports the kill. The victims
        // are the allowed nslookup's UDP flow plus the T1 probes' TCP
        // entries; unconfirmed strays may linger invisibly to the dump
        // (standard conntrack -D semantics: they carry no data and die on
        // timeout), so the count below asserts on the daemon-observed
        // kills while behavior below proves nothing still flows.
        let narrowed_at = std::time::Instant::now();
        let report = set_policy(&client, &deny_all_bundle());
        assert_eq!(report["generation"], 2);
        let apply_took = narrowed_at.elapsed();
        assert!(
            report["flows_revoked"].as_u64().unwrap_or(0) >= 1,
            "narrowing must revoke live flows: {report}"
        );
        assert!(
            apply_took < Duration::from_secs(1),
            "narrowing must cut flows within 1s: {apply_took:?}"
        );
        // Retried SYNs to the revoked address now die at the reject rule:
        // nothing still flows to it.
        let denied_before = chain_deny_counters(app_pid);
        let (still_open, _) = exec_in(
            &client,
            "app",
            &[
                "sh",
                "-c",
                &format!("echo | busybox nc -w 3 {server_ip} 8080"),
            ],
        );
        assert!(!still_open, "revoked address must refuse");
        assert!(
            chain_deny_counters(app_pid) > denied_before,
            "retries must hit the deny verdict"
        );
        // The flushed sets are gone with the narrowed ruleset...
        assert!(
            nft_json(
                app_pid,
                &["list", "set", "inet", "enclave_ws", "allowed_v4_0"]
            )
            .is_none(),
            "narrowing must flush the rule sets"
        );
        // ...and the name no longer resolves.
        let (denied_ok, _) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(!denied_ok, "narrowed name must fail");

        // Restarting reinstalls enforcement from the stored document.
        client
            .post("/v1/sandboxes/netpol/workspaces/app/stop", Some(&json!({})))
            .expect("stop");
        client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/start",
                Some(&json!({})),
            )
            .expect("start");
        let (denied_ok, _) = exec_in(&client, "app", &["busybox", "nslookup", "evil.invalid"]);
        assert!(!denied_ok, "denials must survive a restart");

        // Setting by preset name records provenance and enforces.
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/app/network",
                Some(&json!({ "preset": "none" })),
            )
            .expect("set preset");
        assert_eq!(report["generation"], 3);
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(workspace_dir(&state, "app").join("netpolicy.json"))
                .expect("read doc"),
        )
        .expect("parse doc");
        assert_eq!(doc["preset"]["name"], "none");
        assert_eq!(doc["preset"]["version"], 1);
        let (preset_ok, _) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(!preset_ok, "preset none must deny");

        // A preset that moved under the document reports drift on the
        // show path. Rewriting the recorded version simulates the
        // preset shipping newer contents than the document holds.
        let doc_path = workspace_dir(&state, "app").join("netpolicy.json");
        let mut edited: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&doc_path).expect("read doc"))
                .expect("parse doc");
        edited["preset"]["version"] = serde_json::json!(0);
        std::fs::write(
            &doc_path,
            serde_json::to_string_pretty(&edited).expect("render"),
        )
        .expect("write doc");
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network")
            .expect("show network");
        assert_eq!(shown["preset_drift"]["name"], "none");
        assert_eq!(shown["preset_drift"]["applied_version"], 0);
        assert_eq!(shown["preset_drift"]["current_version"], 1);

        // Ingress: a service in the workspace, published on loopback. The
        // empty ingress section admits the proxy connection...
        let (made, made_out) = exec_in(
            &client,
            "app",
            &[
                "sh",
                "-c",
                "mkdir -p /tmp && echo hello-ingress > /tmp/index.html",
            ],
        );
        assert!(made, "index must write: {made_out}");
        // A `&` child dies with its exec session, so the server runs as
        // a background job instead; `-f` keeps it in the foreground for
        // the job supervisor.
        let job: serde_json::Value = client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/exec",
                Some(&json!({
                    "argv": ["busybox", "httpd", "-f", "-p", "18080", "-h", "/tmp"],
                    "background": true,
                })),
            )
            .expect("launch httpd");
        assert!(
            job["job_id"].is_string(),
            "httpd must launch as a job: {job}"
        );
        let (up, up_out) = exec_in(
            &client,
            "app",
            &[
                "sh",
                "-c",
                "sleep 0.5; busybox wget -q -O - http://127.0.0.1:18080/",
            ],
        );
        assert!(
            up && up_out.contains("hello-ingress"),
            "httpd must serve locally: {up_out}"
        );
        client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/ports",
                Some(&json!({ "spec": "127.0.0.1:18081:18080/tcp" })),
            )
            .expect("publish");
        let mut served = String::new();
        let mut attempt = 0;
        while served.is_empty() && attempt < 20 {
            attempt += 1;
            std::thread::sleep(Duration::from_millis(250));
            if let Ok(mut stream) = TcpStream::connect("127.0.0.1:18081") {
                let _ = stream.write_all(b"GET / HTTP/1.0\r\n\r\n");
                let _ = stream.read_to_string(&mut served);
            }
        }
        assert!(
            served.contains("hello-ingress"),
            "published service must answer through the proxy"
        );

        // ...a deny_from naming loopback cuts it at the proxy, counted...
        let report = set_policy(
            &client,
            &deny_all_bundle_with_ingress(RawIngressPolicy {
                allow_from: Vec::new(),
                deny_from: vec!["127.0.0.1/32".to_string()],
                publish: Vec::new(),
            }),
        );
        assert_eq!(report["generation"], 4);
        let mut denied = String::new();
        if let Ok(mut stream) = TcpStream::connect("127.0.0.1:18081") {
            let _ = stream.write_all(b"GET / HTTP/1.0\r\n\r\n");
            let _ = stream.read_to_string(&mut denied);
        }
        assert!(
            denied.is_empty(),
            "denied peer must get no bytes: {denied:?}"
        );
        let summary: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
            .expect("summary");
        assert!(
            summary["counters"]["ingress_denied"].as_u64().unwrap_or(0) >= 1,
            "denied ingress must count: {summary}"
        );

        // ...and direct arrivals at the workspace IP die in the netns.
        let direct = TcpStream::connect_timeout(
            &format!("{app_ip}:18080").parse().expect("socket addr"),
            Duration::from_secs(2),
        );
        assert!(direct.is_err(), "direct ingress must drop, not answer");

        // Rule surgery: adding the name back re-admits it live...
        let report: serde_json::Value = client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/network/rules",
                Some(&json!({
                    "rule": {
                        "id": "e2e-allow",
                        "action": "allow",
                        "domains": [FAKE_NAME],
                        "cidrs": ["10.200.0.0/24"],
                    },
                })),
            )
            .expect("add rule");
        assert_eq!(report["generation"], 5);
        let (readmitted, output) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(readmitted, "added rule must re-admit: {output}");
        // B2: an explicit resolver is redirected like any port-53 target:
        // the answer comes from the fake (via netd), which 8.8.8.8 would
        // never give for this name.
        let (via_custom, via_custom_out) = exec_in(
            &client,
            "app",
            &["busybox", "nslookup", FAKE_NAME, "8.8.8.8"],
        );
        assert!(
            via_custom,
            "redirected resolver must answer: {via_custom_out}"
        );
        assert_eq!(extract_address(&via_custom_out), server_ip);

        // ...the show path exposes stored, effective, and report views...
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network?effective=1&report=1")
            .expect("show full");
        assert_eq!(shown["policy"]["generation"], 5);
        assert!(
            shown["policy"]["rules"]
                .as_array()
                .is_some_and(|rules| { rules.iter().any(|rule| rule["id"] == "e2e-allow") }),
            "stored rules must list the addition: {shown}"
        );
        assert!(
            shown["policy"]["tls"].is_object(),
            "stored tls policy must surface: {shown}"
        );
        assert!(
            shown["effective"]["rules"]
                .as_array()
                .is_some_and(|rules| { rules.iter().any(|rule| rule["id"] == "e2e-allow") }),
            "effective rules must list the addition: {shown}"
        );
        assert!(
            shown["report"]["digest"].is_string(),
            "report must carry a digest: {shown}"
        );

        // ...removing it denies again...
        let report: serde_json::Value = client
            .delete("/v1/sandboxes/netpol/workspaces/app/network/rules/e2e-allow")
            .expect("remove rule");
        assert_eq!(report["generation"], 6);
        let (denied_ok, _) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(!denied_ok, "removed rule must deny");

        // B1/B3/B4 under default-deny: hardcoded IPs, DoT, and DoH-shaped
        // destinations all die at T1 with nothing inserted, and the
        // denied-packet counter observes the drops.
        let before: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
            .expect("summary before");
        for (host, port, what) in [
            ("8.8.8.8", "443", "hardcoded IP"),
            ("1.1.1.1", "853", "DoT"),
            ("1.1.1.1", "443", "DoH-shaped"),
        ] {
            let cmd = format!("echo | busybox nc -w 2 {host} {port}");
            let (reached, _) = exec_in(&client, "app", &["sh", "-c", cmd.as_str()]);
            assert!(!reached, "{what} must not connect: {host}:{port}");
        }
        let after: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
            .expect("summary after");
        let denied_before = before["counters"]["denied_packets"].as_u64().unwrap_or(0);
        let denied_after = after["counters"]["denied_packets"].as_u64().unwrap_or(0);
        assert!(
            denied_after > denied_before,
            "T1 must count the drops: {denied_before} -> {denied_after}"
        );
        // B2 negative: the explicit resolver is redirected and collapses
        // like the default path.
        let (custom_denied, _) = exec_in(
            &client,
            "app",
            &["busybox", "nslookup", "evil.invalid", "8.8.8.8"],
        );
        assert!(!custom_denied, "redirected denial must fail");

        // ...and monitor mode observes without denying policy: a public
        // name relays and logs would_deny, while the hardcoded
        // rebinding protection holds even in monitor.
        let report: serde_json::Value = client
            .post(
                "/v1/sandboxes/netpol/workspaces/app/network/mode",
                Some(&json!({ "mode": "monitor" })),
            )
            .expect("set mode");
        assert_eq!(report["generation"], 7);
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network")
            .expect("show mode");
        assert_eq!(shown["policy"]["mode"], "monitor");
        let (monitored, output) = exec_in(&client, "app", &["busybox", "nslookup", PUB_NAME]);
        assert!(monitored, "monitor must relay: {output}");
        assert_eq!(extract_address(&output), PUB_ADDR);
        let (rebound, rebound_out) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(
            !rebound && rebound_out.contains("SERVFAIL"),
            "rebinding must hold in monitor: {rebound_out}"
        );
        let log_path = state.join("network").join("decisions.log");
        let logged = std::fs::read_to_string(&log_path).expect("read decision log");
        assert!(
            logged.lines().any(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
                entry["name"] == PUB_NAME && entry["verdict"] == "would_deny"
            }),
            "monitor must log would_deny: {logged}"
        );

        // The CLI drives the same surface end to end.
        let cli = |args: &[&str]| {
            let output = daemon.cli(args);
            assert!(
                output.status.success(),
                "enclave {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr),
            );
            String::from_utf8_lossy(&output.stdout).to_string()
        };
        let shown = cli(&["network", "show", "netpol", "app"]);
        assert!(shown.contains("generation 7"), "{shown}");
        assert!(shown.contains("monitor"), "{shown}");
        let effective = cli(&["network", "show", "netpol", "app", "--effective"]);
        assert!(effective.contains("effective default"), "{effective}");
        let set = cli(&["network", "set", "netpol", "app", "--preset", "git-hosts"]);
        assert!(set.contains("generation 8"), "{set}");
        let allowed = cli(&[
            "network",
            "allow",
            "netpol",
            "app",
            "cli.test",
            "--id",
            "cli-allow",
            "--port",
            "443",
            "--comment",
            "cli proof",
        ]);
        assert!(allowed.contains("rule cli-allow"), "{allowed}");
        assert!(allowed.contains("generation 9"), "{allowed}");
        let denied = cli(&["network", "deny", "netpol", "app", "evil-cli.test"]);
        assert!(denied.contains("generation 10"), "{denied}");
        let shown = cli(&["network", "show", "netpol", "app"]);
        assert!(shown.contains("cli-allow"), "{shown}");
        let removed = cli(&["network", "rule", "remove", "netpol", "app", "cli-allow"]);
        assert!(removed.contains("generation 11"), "{removed}");
        let mode = cli(&["network", "mode", "netpol", "app", "monitor"]);
        assert!(mode.contains("generation 12"), "{mode}");
        let drift = cli(&["network", "drift", "netpol", "app"]);
        assert!(drift.contains("no preset drift"), "{drift}");
        let presets = cli(&["network", "preset", "list"]);
        assert!(presets.contains("git-hosts v1"), "{presets}");
        let preset = cli(&["network", "preset", "show", "git-hosts"]);
        assert!(preset.contains("github.com"), "{preset}");

        // A TOML policy file sets through the same path with provenance.
        let file = state.join("cli-policy.toml");
        std::fs::write(
            &file,
            "mode = \"enforce\"\ndefault = \"deny\"\n\n[[rule]]\nid = \"cli-file\"\naction = \"allow\"\ndomains = [\"file.test\"]\n",
        )
        .expect("write policy file");
        let set = cli(&[
            "network",
            "set",
            "netpol",
            "app",
            "--file",
            file.to_str().expect("path"),
        ]);
        assert!(set.contains("generation 13"), "{set}");
        let shown = cli(&["network", "show", "netpol", "app"]);
        assert!(shown.contains("cli-file"), "{shown}");

        // Creation with a policy stores the document and the start hook
        // enforces it from birth: no set call involved.
        let bundle = allow_bundle(FAKE_NAME, FAKE_UPSTREAM.parse().unwrap(), "10.200.0.0/24");
        client
            .post(
                "/v1/sandboxes/netpol/workspaces",
                Some(&json!({ "name": "filed", "network": bundle })),
            )
            .expect("create with policy");
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(workspace_dir(&state, "filed").join("netpolicy.json"))
                .expect("read created doc"),
        )
        .expect("parse created doc");
        assert_eq!(doc["generation"], 1);
        let (born_ok, born_out) = exec_in(&client, "filed", &["busybox", "nslookup", FAKE_NAME]);
        assert!(born_ok, "created-with policy must enforce: {born_out}");
        let (born_denied, _) = exec_in(&client, "filed", &["busybox", "nslookup", "evil.invalid"]);
        assert!(!born_denied, "created-with default must deny");

        // B20: rewriting resolv.conf changes nothing; port 53 reaches
        // netd regardless of target, and only the fake knows this name.
        let (rewrote, resolv) = exec_in(
            &client,
            "filed",
            &[
                "sh",
                "-c",
                "echo nameserver 8.8.8.8 > /etc/resolv.conf && cat /etc/resolv.conf",
            ],
        );
        assert!(
            rewrote && resolv.contains("8.8.8.8"),
            "resolv.conf must rewrite: {resolv}"
        );
        let (via_rewritten, via_rewritten_out) =
            exec_in(&client, "filed", &["busybox", "nslookup", FAKE_NAME]);
        assert!(
            via_rewritten,
            "redirect must survive resolv.conf: {via_rewritten_out}"
        );
        assert_eq!(extract_address(&via_rewritten_out), server_ip);

        // T3: an SNI policy on `filed`, with the gateway echoing 80/443.
        // Allowed names splice (their bytes round-trip); denied names,
        // ECH, unknown bytes, and uncovered missing SNI close with T3
        // records.
        let _echo = EchoServer::start(&[80, 443]);
        let base_tls = || TlsPolicy {
            explicit_proxy: true,
            ..TlsPolicy::default()
        };
        let make_sni_bundle = |dns: DnsPolicy, tls: TlsPolicy| {
            let mut layers = BTreeMap::new();
            layers.insert(
                Layer::Workspace,
                RawLayerDocument {
                    default: Some(DefaultAction::Deny),
                    rules: vec![
                        raw_allow_rule("tls", &["tls.test"], &["10.200.0.0/24"]),
                        raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                        raw_allow_rule("static", &[], &["10.200.0.1/32"]),
                        raw_allow_rule("redirect", &["redirect.test"], &["10.200.0.0/24"]),
                    ],
                    lists: Vec::new(),
                    profiles: Vec::new(),
                    ceiling: None,
                    ingress: RawIngressPolicy::default(),
                },
            );
            RawPolicyBundle {
                layers,
                mode: Mode::Enforce,
                enforcement: EnforcementLevel::Sni,
                dns,
                response: Default::default(),
                quic: Default::default(),
                tls,
            }
        };
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": make_sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        base_tls(),
                    )
                })),
            )
            .expect("set sni policy");
        assert_eq!(report["generation"], 2);
        for (name, want) in [
            ("tls.test", "10.200.0.1"),
            ("server.test", server_ip.as_str()),
        ] {
            let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", name]);
            assert!(ok, "{name} must resolve: {out}");
            assert_eq!(extract_address(&out), want);
        }
        // N5-A: system governance overrides workspace allows. A system
        // deny for an allowed name refuses with system attribution;
        // clearing restores the workspace verdict. Layer writes bump
        // no workspace generation.
        let sys_doc = RawLayerDocument {
            default: None,
            rules: vec![raw_deny_rule("sys-deny", &["server.test"])],
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        };
        let set: serde_json::Value = client
            .put(
                "/v1/network/layers/system",
                Some(&json!({ "layer": sys_doc })),
            )
            .expect("set system layer");
        assert_eq!(set["generation"], 1);
        let shown: serde_json::Value = client
            .get("/v1/network/layers/system")
            .expect("show system layer");
        assert_eq!(shown["generation"], 1);
        let (ok, _) = exec_in(&client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(!ok, "system deny must govern the workspace allow");
        let governed: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T2"
                            && entry["verdict"] == "deny"
                            && entry["rule_id"] == "sys-deny"
                            && entry["layer"] == "system"
                            && entry["name"] == "server.test"
                    })
                    .collect();
                if !found.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            found
        };
        assert!(
            !governed.is_empty(),
            "system deny must attribute: {governed:?}"
        );
        let cleared: serde_json::Value = client
            .delete("/v1/network/layers/system")
            .expect("clear system layer");
        assert_eq!(cleared["cleared"], true);
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(ok, "clearing must restore resolution: {out}");
        assert_eq!(extract_address(&out), server_ip);
        // Governance re-applies destroy and re-render the ruleset, so
        // re-seed the phase's pins before its probes run.
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "tls.test"]);
        assert!(ok, "re-seed must resolve: {out}");
        assert_eq!(extract_address(&out), "10.200.0.1");
        // N5-C: live forwarder counters read from the running netd.
        let stats: serde_json::Value = client.get("/v1/network/stats").expect("show stats");
        assert_eq!(stats["running"], true);
        assert!(
            stats["stats"]["queries"].as_u64().unwrap_or(0) > 0,
            "queries must count live traffic: {stats}"
        );
        // Pipe raw bytes at a proxied destination; returns what came back.
        let pipe_to = |payload: &[u8], host: &str, port: u16| {
            let cmd = format!(
                "printf '{}' | busybox nc -w 3 {host} {port}",
                printf_escapes(payload)
            );
            exec_in(&client, "filed", &["sh", "-c", cmd.as_str()]).1
        };
        // Slow drip: stdin stays open past the payload so the peek
        // waits out its deadline instead of seeing EOF.
        let pipe_hold = |payload: &[u8], hold_secs: u64, wait_secs: u64, host: &str, port: u16| {
            let cmd = format!(
                "(printf '{}'; sleep {hold_secs}) | busybox nc -w {wait_secs} {host} {port}",
                printf_escapes(payload)
            );
            exec_in(&client, "filed", &["sh", "-c", cmd.as_str()]).1
        };
        let live_ruleset = || {
            let (_, filed_pid) = workspace_record(&state, "filed");
            let output = std::process::Command::new("nsenter")
                .args([
                    "-t",
                    &filed_pid.to_string(),
                    "-n",
                    "nft",
                    "list",
                    "table",
                    "inet",
                    "enclave_ws",
                ])
                .output()
                .expect("nsenter nft");
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let t3_records = || {
            std::fs::read_to_string(state.join("network").join("decisions.log"))
                .expect("read decision log")
                .lines()
                .filter_map(|line| {
                    let entry: serde_json::Value = serde_json::from_str(line).ok()?;
                    (entry["tier"] == "T3").then_some(entry)
                })
                .collect::<Vec<_>>()
        };
        // Allowed SNI splices: the hello round-trips through the proxy.
        let back = pipe_to(
            &client_hello_bytes(Some("tls.test"), false),
            "10.200.0.1",
            443,
        );
        assert!(
            back.contains("tls.test"),
            "spliced hello must echo: {back:?}"
        );
        // Denied SNI closes with nothing.
        let back = pipe_to(
            &client_hello_bytes(Some("evil.test"), false),
            "10.200.0.1",
            443,
        );
        assert!(!back.contains("evil"), "denied SNI must close: {back:?}");
        // HTTP Host allows and 403s.
        let get = |host: &str| format!("GET /index.html HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let back = pipe_to(get("tls.test").as_bytes(), "10.200.0.1", 80);
        assert!(
            back.contains("tls.test"),
            "allowed Host must echo: {back:?}"
        );
        let back = pipe_to(get("evil.test").as_bytes(), "10.200.0.1", 80);
        assert!(
            back.contains("403 Forbidden"),
            "denied Host must 403: {back:?}"
        );
        assert!(
            back.contains("Blocked by Enclave"),
            "block page must render: {back:?}"
        );
        // ECH blocks by default; unknown bytes reset.
        let back = pipe_to(
            &client_hello_bytes(Some("tls.test"), true),
            "10.200.0.1",
            443,
        );
        assert!(!back.contains("tls.test"), "ECH must block: {back:?}");
        let back = pipe_to(b"SSH-2.0-probe\r\n", "10.200.0.1", 443);
        assert!(back.is_empty(), "unknown bytes must reset: {back:?}");
        // Missing SNI splices on static cover (/32) and denies off it.
        let back = pipe_to(&client_hello_bytes(None, false), "10.200.0.1", 443);
        assert!(!back.is_empty(), "static-covered no-SNI must splice");
        let back = pipe_to(&client_hello_bytes(None, false), server_ip.as_str(), 443);
        assert!(back.is_empty(), "uncovered no-SNI must close: {back:?}");
        // CONNECT to the transparent path is rejected, not tunneled.
        let back = pipe_to(
            b"CONNECT tls.test:443 HTTP/1.1\r\nHost: tls.test\r\n\r\n",
            "10.200.0.1",
            443,
        );
        assert!(back.is_empty(), "transparent CONNECT must reset: {back:?}");
        // Explicit mode on direct dials: CONNECT tunnels after 200 with
        // pipelined bytes forwarded, denied names 403, absolute-form
        // GET flows whole.
        let back = pipe_to(
            b"CONNECT tls.test:443 HTTP/1.1\r\nHost: tls.test\r\n\r\nPING",
            "127.0.0.1",
            8443,
        );
        assert!(
            back.contains("200 Connection Established"),
            "explicit CONNECT must 200: {back:?}"
        );
        assert!(back.contains("PING"), "tunnel must echo: {back:?}");
        let back = pipe_to(
            b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            "127.0.0.1",
            8443,
        );
        assert!(
            back.contains("403 Forbidden"),
            "explicit CONNECT deny must 403: {back:?}"
        );
        assert!(
            back.contains("Blocked by Enclave"),
            "explicit deny must render the block page: {back:?}"
        );
        let back = pipe_to(
            b"GET http://tls.test/ HTTP/1.1\r\nHost: tls.test\r\n\r\n",
            "127.0.0.1",
            8443,
        );
        assert!(
            back.contains("http://tls.test/"),
            "absolute-form GET must flow whole: {back:?}"
        );
        // Explicit mode injects the proxy variables into execs.
        let (_, proxy_env) = exec_in(&client, "filed", &["sh", "-c", "echo $HTTP_PROXY"]);
        assert!(
            proxy_env.contains("http://127.0.0.1:8443"),
            "HTTP_PROXY must inject: {proxy_env:?}"
        );
        // Default sinkhole: denied names resolve to the proxy-served
        // address, and HTTP there lands on the deny path's block page.
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": make_sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            on_deny: OnDeny::Sinkhole,
                            ..DnsPolicy::default()
                        },
                        base_tls(),
                    )
                })),
            )
            .expect("set sinkhole policy");
        assert_eq!(report["generation"], 3);
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(ok, "sinkholed name must resolve: {out}");
        assert_eq!(extract_address(&out), "192.0.2.1");
        let back = pipe_to(
            b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            "192.0.2.1",
            80,
        );
        assert!(
            back.contains("403 Forbidden"),
            "sinkhole HTTP must serve the block page: {back:?}"
        );
        assert!(
            back.contains("Blocked by Enclave"),
            "sinkhole page must render: {back:?}"
        );
        // B15: every redirect hop evaluates fresh. Hop one (allowed)
        // 302s to a denied name; hop two denies at T3, both through
        // the injected proxy and direct via the sinkhole. Scoped: the
        // owned-sinkhole phase below expects .2:80 unserved.
        {
            let _redirect = MiniRedirect::start("10.200.0.2", 80, "http://evil.test/");
            let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "redirect.test"]);
            assert!(ok, "redirect name must resolve: {out}");
            for prefix in [
                "",
                "env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy ",
            ] {
                let (ok, out) = exec_in(
                    &client,
                    "filed",
                    &[
                        "sh",
                        "-c",
                        &format!("{prefix}busybox wget -O- -T 5 http://redirect.test/"),
                    ],
                );
                assert!(!ok, "redirect to denied host must fail: {out}");
                assert!(
                    out.contains("403"),
                    "hop two must die at the block page: {out}"
                );
            }
        }
        // Operator-owned sinkhole: reachable on web ports (fast refuse
        // from the unserved address, not a drop and not a redirect).
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": make_sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            on_deny: OnDeny::Sinkhole,
                            sinkhole_address: Some("10.200.0.2".parse::<std::net::IpAddr>().unwrap()),
                            ..DnsPolicy::default()
                        },
                        base_tls(),
                    )
                })),
            )
            .expect("set owned-sinkhole policy");
        assert_eq!(report["generation"], 4);
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(ok, "owned sinkhole must resolve: {out}");
        assert_eq!(extract_address(&out), "10.200.0.2");
        let back = pipe_to(
            b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n",
            "10.200.0.2",
            80,
        );
        assert!(
            back.contains("Connection refused")
                && !back.contains("timed out")
                && !back.contains("403"),
            "owned sinkhole must refuse fast, unredirected: {back:?}"
        );
        // Idle timeout fires live: a splice to a silent upstream on a
        // configured TLS port ends at the knob, not at the nc timeout,
        // and still records its allow.
        let _idle = IdleStub::start(8444);
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": make_sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        TlsPolicy {
                            tls_ports: vec![8444],
                            idle_timeout_secs: Some(1),
                            ..base_tls()
                        },
                    )
                })),
            )
            .expect("set idle policy");
        assert_eq!(report["generation"], 5);
        // The push replaces the ruleset (fresh sets), so re-grant.
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "tls.test"]);
        assert!(ok, "tls.test must resolve: {out}");
        let allows_before = t3_records()
            .iter()
            .filter(|entry| entry["verdict"] == "allow")
            .count();
        let started = std::time::Instant::now();
        let back = pipe_to(
            &client_hello_bytes(Some("tls.test"), false),
            "10.200.0.1",
            8444,
        );
        let waited = started.elapsed();
        assert!(
            back.is_empty() && !back.contains("timed out"),
            "idle splice must end silently: {back:?}"
        );
        assert!(
            waited >= Duration::from_millis(800),
            "idle close must wait out the knob: {waited:?}"
        );
        let allows_after = t3_records()
            .iter()
            .filter(|entry| entry["verdict"] == "allow")
            .count();
        assert_eq!(
            allows_after,
            allows_before + 1,
            "idled splice must still record its allow"
        );
        // B11: QUIC stays dropped even to statically covered hosts.
        // BusyBox nc has no UDP mode here, so prove the live order
        // instead: the kernel drop sits above every portless accept,
        // and drop semantics are the kernel's own.
        let ruleset = live_ruleset();
        let drop = ruleset
            .find("udp dport 443")
            .expect("live QUIC drop must exist");
        let window_end = (drop + 120).min(ruleset.len());
        assert!(
            ruleset[drop..window_end].contains("drop"),
            "UDP 443 rule must drop: {ruleset}"
        );
        let portless = ruleset
            .find("ip daddr @static_allow")
            .expect("live static accept must exist");
        assert!(
            drop < portless,
            "QUIC drop must precede portless accepts: {ruleset}"
        );
        // B13: ambiguous headers close instead of splicing.
        let back = pipe_to(
            b"GET / HTTP/1.1\r\nHost: tls.test\r\nHost: evil.test\r\n\r\n",
            "10.200.0.1",
            80,
        );
        assert!(back.is_empty(), "duplicate Host must close: {back:?}");
        // B12: a slow drip waits out the handshake deadline, then closes.
        let started = std::time::Instant::now();
        let back = pipe_hold(b"GET ", 12, 13, "10.200.0.1", 443);
        assert!(
            back.is_empty() && !back.contains("timed out"),
            "slow drip must close silently: {back:?}"
        );
        assert!(
            started.elapsed() >= Duration::from_secs(9),
            "drip must wait out the deadline: {:?}",
            started.elapsed()
        );
        let records = t3_records();
        assert!(
            records
                .iter()
                .any(|entry| entry["name"] == "tls.test" && entry["verdict"] == "allow"),
            "T3 allow must log: {records:?}"
        );
        assert!(
            records
                .iter()
                .any(|entry| entry["name"] == "evil.test" && entry["verdict"] == "deny"),
            "T3 deny must log: {records:?}"
        );
        assert!(
            records.iter().any(|entry| entry["method"] == "CONNECT"
                && entry["name"] == "tls.test"
                && entry["verdict"] == "allow"),
            "explicit CONNECT allow must log: {records:?}"
        );
        // B7: one shared IP, split by SNI.
        assert!(
            records.iter().any(|entry| entry["dst_ip"] == "10.200.0.1"
                && entry["name"] == "tls.test"
                && entry["verdict"] == "allow")
                && records.iter().any(|entry| entry["dst_ip"] == "10.200.0.1"
                    && entry["name"] == "evil.test"
                    && entry["verdict"] == "deny"),
            "shared-IP SNI split must log: {records:?}"
        );

        // Splice latency smoke: five sequential hello round-trips must
        // average well under a half second each. This guards the
        // seconds-scale dial-timeout class, not the millisecond target
        // (the N6 perf harness measures that without spawn overhead).
        let started = std::time::Instant::now();
        for _ in 0..5 {
            let back = pipe_to(
                &client_hello_bytes(Some("tls.test"), false),
                "10.200.0.1",
                443,
            );
            assert!(back.contains("tls.test"), "smoke splice must echo");
        }
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "splice smoke too slow: {:?}",
            started.elapsed()
        );

        // Killing netd fails closed (REDIRECT refuses) and the
        // supervisor repushes on respawn: resolution recovers.
        let ss = std::process::Command::new("ss")
            .args(["-ulpnH"])
            .output()
            .expect("ss");
        let netd_pid: u32 = String::from_utf8_lossy(&ss.stdout)
            .lines()
            .find(|line| line.contains("10.200.0.2:53"))
            .and_then(|line| line.split("pid=").nth(1)?.split(',').next()?.parse().ok())
            .expect("netd pid");
        std::process::Command::new("kill")
            .args(["-9", &netd_pid.to_string()])
            .output()
            .expect("kill netd");
        let back = pipe_to(
            &client_hello_bytes(Some("tls.test"), false),
            "10.200.0.1",
            443,
        );
        assert!(
            back.contains("refused"),
            "dead proxy must refuse, not hang or splice: {back:?}"
        );
        let recovered = std::time::Instant::now();
        let ok = loop {
            let (ok, _) = exec_in(&client, "filed", &["busybox", "nslookup", "tls.test"]);
            if ok || recovered.elapsed() >= Duration::from_secs(20) {
                break ok;
            }
            std::thread::sleep(Duration::from_millis(500));
        };
        assert!(ok, "supervisor must repush after netd respawn");

        // B8: with SNI/IP consistency on, an allowed SNI aimed at an
        // address observed only for another name is spoofed and denied.
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": make_sni_bundle(
                        DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        TlsPolicy {
                            verify_sni_ip: true,
                            ..base_tls()
                        },
                    )
                })),
            )
            .expect("set verify policy");
        assert_eq!(report["generation"], 6);
        for name in ["tls.test", "server.test"] {
            let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", name]);
            assert!(ok, "{name} must resolve: {out}");
        }
        let back = pipe_to(
            &client_hello_bytes(Some("tls.test"), false),
            server_ip.as_str(),
            443,
        );
        assert!(back.is_empty(), "spoofed SNI must deny: {back:?}");
        let records = t3_records();
        assert!(
            records
                .iter()
                .any(|entry| entry["reason"] == "sni_ip_mismatch" && entry["verdict"] == "deny"),
            "mismatch must log: {records:?}"
        );

        // B6: CNAME cloaking fails closed. The first-party name is
        // allowed but its chain ends at a denied tracker, so the whole
        // resolution denies. The server rule stays so crash recovery
        // below still resolves.
        let mut cloak_layers = BTreeMap::new();
        cloak_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("cloaked", &["cloaked.test"], &[]),
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    raw_deny_rule("no-track", &["tracker.test"]),
                ],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers: cloak_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Sni,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: base_tls(),
                    }
                })),
            )
            .expect("set cloak policy");
        assert_eq!(report["generation"], 7);
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "cloaked.test"]);
        assert!(!ok, "cloaked name must not resolve: {out}");

        // N3-C: lists enforce end to end. A deny list blocks its name
        // at T2; an allow list admits (and grants) its name. The
        // server rule stays so crash recovery below still resolves.
        let block: serde_json::Value = client
            .post(
                "/v1/network/lists",
                Some(&json!({"name": "e2e-block", "format": "plain", "text": "evil.test\n"})),
            )
            .expect("create block list");
        assert_eq!(block["version"], "1");
        let allow: serde_json::Value = client
            .post(
                "/v1/network/lists",
                Some(&json!({"name": "e2e-ok", "format": "plain", "text": "good.test\n"})),
            )
            .expect("create allow list");
        assert_eq!(allow["version"], "1");
        let mut list_layers = BTreeMap::new();
        list_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_allow_rule(
                    "server",
                    &["server.test"],
                    &["10.200.0.0/24"],
                )],
                lists: vec![
                    enclave_netpolicy::policy::RawListReference {
                        reference: "e2e-block@1".to_string(),
                        action: Action::Deny,
                        exceptions: Vec::new(),
                        categories: Vec::new(),
                    },
                    enclave_netpolicy::policy::RawListReference {
                        reference: "e2e-ok@1".to_string(),
                        action: Action::Allow,
                        exceptions: Vec::new(),
                        categories: Vec::new(),
                    },
                ],
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers: list_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Sni,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: base_tls(),
                    }
                })),
            )
            .expect("set list policy");
        assert_eq!(report["generation"], 8);
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(!ok, "listed name must not resolve: {out}");
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "good.test"]);
        assert!(ok, "allow-listed name must resolve: {out}");
        assert_eq!(extract_address(&out), "8.8.8.8");
        let decisions = std::fs::read_to_string(state.join("network").join("decisions.log"))
            .expect("read decision log");
        let t2: Vec<serde_json::Value> = decisions
            .lines()
            .filter_map(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).ok()?;
                (entry["tier"] == "T2").then_some(entry)
            })
            .collect();
        assert!(
            t2.iter().any(|entry| entry["name"] == "evil.test"
                && entry["verdict"] == "deny"
                && entry["reason"] == "list"),
            "list deny must log: {t2:?}"
        );
        assert!(
            t2.iter().any(|entry| entry["name"] == "good.test"
                && entry["verdict"] == "allow"
                && entry["reason"] == "list"),
            "list allow must log: {t2:?}"
        );
        // N5-B: ceilings bound governance. Static allows must fit the
        // ceiling at compile time, while list grants (unverifiable
        // statically) re-check at runtime: good.test leaves the
        // ceiling and denies even though its list allows.
        let ceiling_doc = |domains: Vec<String>| RawLayerDocument {
            default: None,
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: Some(RawCeiling {
                domains,
                cidrs: vec!["10.200.0.0/24".to_string()],
            }),
            ingress: RawIngressPolicy::default(),
        };
        let set: serde_json::Value = client
            .put(
                "/v1/network/layers/system",
                Some(&json!({ "layer": ceiling_doc(vec!["server.test".to_string()]) })),
            )
            .expect("set ceiling");
        assert_eq!(set["generation"], 1);
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(ok, "within-ceiling must resolve: {out}");
        let (ok, _) = exec_in(&client, "filed", &["busybox", "nslookup", "good.test"]);
        assert!(!ok, "ceiling must deny outside list grants");
        let capped: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T2"
                            && entry["verdict"] == "deny"
                            && entry["reason"] == "ceiling"
                            && entry["rule_id"] == "ceiling:system"
                            && entry["layer"] == "system"
                            && entry["name"] == "good.test"
                    })
                    .collect();
                if !found.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            found
        };
        assert!(!capped.is_empty(), "ceiling deny must log: {capped:?}");
        client
            .delete("/v1/network/layers/system")
            .expect("clear ceiling");
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "good.test"]);
        assert!(ok, "clearing must restore resolution: {out}");
        assert_eq!(extract_address(&out), "8.8.8.8");

        // N3-D: feed-backed lists refresh through trust and guards. The
        // origin publishes signed versions; poison and shrink keep
        // last-good with errors instead of widening.
        let origin = FeedOrigin::start(FEED_V1, FEED_SIG_V1);
        let created: serde_json::Value = client
            .post(
                "/v1/network/lists",
                Some(&json!({
                    "name": "e2e-feed",
                    "format": "plain",
                    "text": "seed.test\n",
                    "feed": {
                        "url": origin.url(),
                        "format": "plain",
                        "channel": "stable",
                        "refresh_secs": 3600,
                        "minisign_key": FEED_KEY_B64,
                    },
                })),
            )
            .expect("create feed list");
        assert_eq!(created["version"], "1");
        let refreshed: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh feed");
        assert_eq!(refreshed["version"], "2");
        assert_eq!(refreshed["entries"], 1);
        let mut feed_layers = BTreeMap::new();
        feed_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_allow_rule(
                    "server",
                    &["server.test"],
                    &["10.200.0.0/24"],
                )],
                lists: vec![enclave_netpolicy::policy::RawListReference {
                    reference: "e2e-feed@stable".to_string(),
                    action: Action::Deny,
                    exceptions: Vec::new(),
                    categories: Vec::new(),
                }],
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers: feed_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Sni,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: base_tls(),
                    }
                })),
            )
            .expect("set feed policy");
        assert_eq!(report["generation"], 9);
        let (ok, _) = exec_in(&client, "filed", &["busybox", "nslookup", "evil.test"]);
        assert!(!ok, "feed-listed name must not resolve");
        // Publish v2: the channel follows and the new name blocks.
        origin.publish(FEED_V2, FEED_SIG_V2, "\"v2\"");
        let refreshed: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh feed v2");
        assert_eq!(refreshed["version"], "3");
        let (ok, _) = exec_in(&client, "filed", &["busybox", "nslookup", "tracker.test"]);
        assert!(!ok, "updated feed name must not resolve");
        // Poison (stale signature over new bytes) keeps last-good.
        origin.publish("garbage\n", FEED_SIG_V2, "\"v3\"");
        let poisoned: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh poison");
        assert!(poisoned["kept_last_good"].as_bool().unwrap());
        assert!(poisoned["error"]
            .as_str()
            .unwrap_or("")
            .contains("minisign"));
        // Validly signed emptiness trips the shrink floor instead.
        origin.publish("", FEED_EMPTY_SIG, "\"v4\"");
        let shrunk: serde_json::Value = client
            .post(
                "/v1/network/lists/refresh",
                Some(&json!({"name": "e2e-feed"})),
            )
            .expect("refresh shrink");
        assert!(shrunk["kept_last_good"].as_bool().unwrap());
        let (ok, _) = exec_in(&client, "filed", &["busybox", "nslookup", "tracker.test"]);
        assert!(!ok, "last-good must still block after poison and shrink");

        // N3-E: built-in DoH lists feed the T1 doh sets. Static
        // networks install at apply; resolved endpoint addresses
        // (direct or CNAME-cloaked) feed dynamically; and the :443
        // drops hold even though the policy allows the names.
        let mut doh_layers = BTreeMap::new();
        doh_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("doh", &["dns.google"], &[]),
                    raw_allow_rule("shroud", &["shroud.test"], &[]),
                ],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers: doh_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Ip,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: Default::default(),
                    }
                })),
            )
            .expect("set doh policy");
        assert_eq!(report["generation"], 10);
        let (_, filed_pid) = workspace_record(&state, "filed");
        let doh_v4 = || {
            nft_json(filed_pid, &["list", "set", "inet", "enclave_ws", "doh_v4"])
                .map(|rendered| rendered.to_string())
                .unwrap_or_default()
        };
        assert!(
            doh_v4().contains("8.8.8.8"),
            "static DoH networks must install at apply"
        );
        // Allowed names still resolve: the drops only take :443.
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "dns.google"]);
        assert!(ok, "allowed DoH name must resolve: {out}");
        assert_eq!(extract_address(&out), "203.0.113.9");
        assert!(
            doh_v4().contains("203.0.113.9"),
            "resolved endpoint must feed the doh sets"
        );
        let (ok, out) = exec_in(&client, "filed", &["busybox", "nslookup", "shroud.test"]);
        assert!(ok, "allowed CNAME must resolve: {out}");
        assert!(
            doh_v4().contains("203.0.113.10"),
            "CNAME-cloaked endpoint must feed the doh sets"
        );
        // ...while :443 to a fed address drops despite the allow.
        let denied_before = chain_counters(filed_pid, "enclave-deny");
        exec_in(
            &client,
            "filed",
            &["sh", "-c", "echo | busybox nc -w 3 203.0.113.9 443"],
        );
        assert!(
            chain_counters(filed_pid, "enclave-deny") > denied_before,
            "DoH :443 must drop even when the name is allowed"
        );

        // N3-G: learn aggregates the decision log per workspace, and
        // generates candidates from it. Filed ran enforce (allows and
        // denies); app ran monitor (would-deny).
        let learned: serde_json::Value = client
            .get("/v1/network/learn?workspace=filed&top=100")
            .expect("learn show");
        assert!(
            learned["total_names"].as_u64().unwrap_or(0) >= 5,
            "filed must have observations: {learned}"
        );
        let names = learned["names"].as_array().cloned().unwrap_or_default();
        assert!(
            names.iter().any(|entry| entry["name"] == "server.test"
                && entry["allowed"].as_u64().unwrap_or(0) >= 1),
            "server.test must aggregate allows: {names:?}"
        );
        assert!(
            names
                .iter()
                .any(|entry| entry["name"] == "dns.google"
                    && entry["hits"].as_u64().unwrap_or(0) >= 1),
            "dns.google must aggregate: {names:?}"
        );
        let generated: serde_json::Value = client
            .get("/v1/network/learn/generate?workspace=app&verdict=would_deny")
            .expect("learn generate");
        assert!(
            generated["names"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .any(|name| name == PUB_NAME),
            "monitor observations must generate: {generated}"
        );
        assert!(
            generated["text"].as_str().unwrap_or("").contains(PUB_NAME),
            "generated text must carry the name: {generated}"
        );

        // N3-H: profiles expand store-side into enforcement. An
        // unknown profile fails the write closed; the deny inside the
        // written profile blocks through the expansion.
        let profile: serde_json::Value = client
            .put(
                "/v1/network/profiles/e2e-prof",
                Some(&json!({
                    "description": "e2e profile",
                    "lists": [{"use": "e2e-feed@stable", "action": "deny"}],
                })),
            )
            .expect("write profile");
        assert_eq!(profile["lists"], 1);
        let mut prof_layers = BTreeMap::new();
        prof_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![raw_allow_rule(
                    "server",
                    &["server.test"],
                    &["10.200.0.0/24"],
                )],
                lists: Vec::new(),
                profiles: vec!["e2e-prof".to_string()],
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let prof_bundle = RawPolicyBundle {
            layers: prof_layers,
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Ip,
            dns: DnsPolicy {
                upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                ..DnsPolicy::default()
            },
            response: Default::default(),
            quic: Default::default(),
            tls: Default::default(),
        };
        let mut unknown = prof_bundle.clone();
        unknown
            .layers
            .get_mut(&Layer::Workspace)
            .expect("workspace")
            .profiles
            .push("nope".to_string());
        client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({ "policy": unknown })),
            )
            .expect_err("unknown profile must fail");
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({ "policy": prof_bundle })),
            )
            .expect("set profile policy");
        assert_eq!(report["generation"], 11);
        let (ok, _) = exec_in(&client, "filed", &["busybox", "nslookup", "tracker.test"]);
        assert!(!ok, "profile deny must block through expansion");

        // N4-A: T4 filters plaintext requests by URL and method. The
        // origin serves both paths, so only the filter explains the
        // 403; dials go direct to the origin IP (no DNS), with the
        // name carried in Host, so rebinding never enters the picture.
        let _origin = MiniOrigin::start();
        let mut url_layers = BTreeMap::new();
        url_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    RawRule {
                        id: Some("files".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["http://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: vec!["GET".to_string()],
                        enforcement: None,
                        comment: None,
                        expires_at: None,
                        labels: BTreeMap::new(),
                    },
                ],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers: url_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Url,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: Default::default(),
                    }
                })),
            )
            .expect("set url policy");
        assert_eq!(report["generation"], 12);
        let get = |target: &str| {
            pipe_to(
                format!("GET {target} HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
                ORIGIN_IP,
                80,
            )
        };
        let back = get("/pub/a");
        assert!(
            back.contains("200 OK") && back.contains("good"),
            "allowed path must relay: {back:?}"
        );
        let back = get("/secret/a");
        assert!(
            back.contains("403") && back.contains("Blocked by Enclave"),
            "denied path must 403: {back:?}"
        );
        // Pipelined keep-alive: one connection, two verdicts, paired.
        let back = pipe_to(
            b"GET /pub/a HTTP/1.1\r\nHost: files.test\r\n\r\nGET /secret/a HTTP/1.1\r\nHost: files.test\r\n\r\n",
            ORIGIN_IP,
            80,
        );
        assert!(
            back.contains("200 OK") && back.contains("403"),
            "pipelined pair must split: {back:?}"
        );
        let t4_records: Vec<serde_json::Value> =
            std::fs::read_to_string(state.join("network").join("decisions.log"))
                .expect("read decision log")
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .filter(|entry: &serde_json::Value| entry["tier"] == "T4")
                .collect();
        assert!(
            t4_records.iter().any(|entry| entry["name"] == "files.test"
                && entry["verdict"] == "allow"
                && entry["url"] == "http://files.test/pub/a"),
            "T4 allow must log: {t4_records:?}"
        );
        assert!(
            t4_records.iter().any(|entry| entry["name"] == "files.test"
                && entry["verdict"] == "deny"
                && entry["url"] == "http://files.test/secret/a"),
            "T4 deny must log: {t4_records:?}"
        );

        // N4-C: selective TLS interception. The origin presents a leaf
        // for files.test; the proxy terminates with its own issued
        // leaf, verifies upstream, and filters the decrypted requests.
        // The origin transcript proves /secret never arrived.
        let origin = TlsOrigin::start(&state);
        // N4-E: provision trust through the API, not the state dir.
        let ca: serde_json::Value = client.get("/v1/network/ca").expect("show ca");
        let ca_pem = ca["certificate_pem"].as_str().expect("ca pem").to_string();
        let fingerprint = ca["sha256"].as_str().expect("ca fingerprint");
        assert_eq!(fingerprint.len(), 64, "sha256 must be 64 hex chars");
        assert!(
            ca_pem.contains("BEGIN CERTIFICATE"),
            "ca must provision PEM"
        );
        let (ok, _) = exec_in(
            &client,
            "filed",
            &[
                "sh",
                "-c",
                &format!("cat > /tmp/ca.crt <<'EOF'\n{ca_pem}EOF"),
            ],
        );
        assert!(ok, "ca must land in the workspace");
        for (file, target) in [
            ("/tmp/req-pub.txt", "/pub/a"),
            ("/tmp/req-secret.txt", "/secret/a"),
        ] {
            let (ok, _) = exec_in(
                &client,
                "filed",
                &[
                    "sh",
                    "-c",
                    &format!(
                        "printf 'GET {target} HTTP/1.1\\r\\nHost: files.test\\r\\nConnection: close\\r\\n\\r\\n' > {file}"
                    ),
                ],
            );
            assert!(ok, "request file must land: {file}");
        }
        let (ok, _) = exec_in(
            &client,
            "filed",
            &[
                "sh",
                "-c",
                "printf 'GET /pub/a HTTP/1.1\\r\\nHost: files.test\\r\\n\\r\\nGET /secret/a HTTP/1.1\\r\\nHost: files.test\\r\\n\\r\\n' > /tmp/req-both.txt",
            ],
        );
        assert!(ok, "pipelined request must land");
        let mut tls_layers = BTreeMap::new();
        tls_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    RawRule {
                        id: Some("files-http".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["http://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: Vec::new(),
                        enforcement: None,
                        comment: None,
                        expires_at: None,
                        labels: BTreeMap::new(),
                    },
                    RawRule {
                        id: Some("files-https".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["https://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: Vec::new(),
                        enforcement: None,
                        comment: None,
                        expires_at: None,
                        labels: BTreeMap::new(),
                    },
                ],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers: tls_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Url,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: Default::default(),
                    }
                })),
            )
            .expect("set https url policy");
        assert_eq!(report["generation"], 13);
        let probe = |request: &str| {
            exec_in(
                &client,
                "filed",
                &[
                    "tlsprobe",
                    "--ca",
                    "/tmp/ca.crt",
                    "--sni",
                    "files.test",
                    "--connect",
                    "10.200.0.2:443",
                    "--request",
                    request,
                ],
            )
        };
        let (ok, out) = probe("/tmp/req-pub.txt");
        assert!(
            ok && out.contains("200 OK") && out.contains("good"),
            "intercepted allow must relay: {out:?}"
        );
        let (ok, out) = probe("/tmp/req-secret.txt");
        assert!(
            ok && out.contains("403") && out.contains("Blocked by Enclave"),
            "intercepted deny must 403: {out:?}"
        );
        let (ok, out) = probe("/tmp/req-both.txt");
        assert!(
            ok && out.contains("200 OK") && out.contains("403"),
            "pipelined TLS pair must split: {out:?}"
        );
        let saw = origin.saw();
        assert!(saw.iter().any(|target| target == "/pub/a"), "{saw:?}");
        assert!(
            !saw.iter().any(|target| target == "/secret/a"),
            "denied request reached origin: {saw:?}"
        );
        let t4_tls: Vec<serde_json::Value> =
            std::fs::read_to_string(state.join("network").join("decisions.log"))
                .expect("read decision log")
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .filter(|entry: &serde_json::Value| {
                    entry["tier"] == "T4" && entry["url"] == "https://files.test/secret/a"
                })
                .collect();
        assert!(
            t4_tls.iter().any(|entry| entry["verdict"] == "deny"),
            "T4 https deny must log: {t4_tls:?}"
        );
        // N4-D: verified upstream origination. A foreign CA's leaf for
        // the same name fails verification: the flow closes without a
        // relay and records UpstreamCertInvalid. The foreign origin
        // takes .3:443 (443 stays inside the host filter's web ports;
        // a fresh port would need host-rule coverage per tls_ports).
        // enclave0 is the daemon-owned bridge (see network::bridge);
        // the alias is idempotent across reruns via replace.
        let addr_out = std::process::Command::new("ip")
            .args(["addr", "replace", "10.200.0.3/32", "dev", "enclave0"])
            .output()
            .expect("alias .3 on the bridge");
        assert!(
            addr_out.status.success(),
            "bridge alias must apply: {addr_out:?}"
        );
        let foreign_dir = state.join("foreign-ca");
        std::fs::create_dir_all(&foreign_dir).expect("foreign ca dir");
        let foreign_ca = enclave_ca::ensure_ca(&foreign_dir).expect("foreign ca");
        let _foreign = TlsOrigin::start_on(&foreign_ca, "10.200.0.3", 443);
        let (ok, out) = exec_in(
            &client,
            "filed",
            &[
                "tlsprobe",
                "--ca",
                "/tmp/ca.crt",
                "--sni",
                "files.test",
                "--connect",
                "10.200.0.3:443",
                "--request",
                "/tmp/req-pub.txt",
            ],
        );
        assert!(!ok, "foreign upstream must fail closed: {out:?}");
        // The deny races the probe's failure: poll briefly so async
        // record ingestion lands before the assert judges it.
        let bad_upstream: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T3" && entry["reason"] == "upstream_cert_invalid"
                    })
                    .collect();
                if !found.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            found
        };
        assert!(
            bad_upstream
                .iter()
                .any(|entry| entry["name"] == "files.test"
                    && entry["dst_ip"] == "10.200.0.3"
                    && entry["dst_port"] == 443),
            "foreign upstream must log: {bad_upstream:?}"
        );
        // N4-G: a client trusting the wrong CA rejects the issued leaf
        // and the flow dies unrelayed with a T3 deny record.
        let foreign_pem = std::fs::read_to_string(&foreign_ca.0).expect("read foreign ca");
        let (ok, _) = exec_in(
            &client,
            "filed",
            &[
                "sh",
                "-c",
                &format!("cat > /tmp/foreign-ca.crt <<'EOF'\n{foreign_pem}EOF"),
            ],
        );
        assert!(ok, "foreign ca must land in the workspace");
        let (ok, _) = exec_in(
            &client,
            "filed",
            &[
                "tlsprobe",
                "--ca",
                "/tmp/foreign-ca.crt",
                "--sni",
                "files.test",
                "--connect",
                "10.200.0.2:443",
                "--request",
                "/tmp/req-pub.txt",
            ],
        );
        assert!(!ok, "wrong-CA client must fail closed");
        let bad_client: Vec<serde_json::Value> = {
            let mut found = Vec::new();
            for _ in 0..50 {
                found = std::fs::read_to_string(state.join("network").join("decisions.log"))
                    .expect("read decision log")
                    .lines()
                    .filter_map(|line| serde_json::from_str(line).ok())
                    .filter(|entry: &serde_json::Value| {
                        entry["tier"] == "T3"
                            && entry["reason"] == "unknown_protocol"
                            && entry["name"] == "files.test"
                            && entry["dst_ip"] == "10.200.0.2"
                            && entry["dst_port"] == 443
                            && entry["policy_generation"] == 13
                    })
                    .collect();
                if !found.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            found
        };
        assert!(
            !bad_client.is_empty(),
            "wrong-CA close must log: {bad_client:?}"
        );
        // Excluded hosts splice opaque: the same request the filter
        // denied now flows unjudged to the origin.
        let mut open_layers = BTreeMap::new();
        open_layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(DefaultAction::Deny),
                rules: vec![
                    raw_allow_rule("server", &["server.test"], &["10.200.0.0/24"]),
                    RawRule {
                        id: Some("files-https".to_string()),
                        action: Action::Allow,
                        domains: Vec::new(),
                        urls: vec!["https://files.test/pub/**".to_string()],
                        cidrs: Vec::new(),
                        ports: Vec::new(),
                        protocol: None,
                        methods: Vec::new(),
                        enforcement: None,
                        comment: None,
                        expires_at: None,
                        labels: BTreeMap::new(),
                    },
                ],
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/filed/network",
                Some(&json!({
                    "policy": RawPolicyBundle {
                        layers: open_layers,
                        mode: Mode::Enforce,
                        enforcement: EnforcementLevel::Url,
                        dns: DnsPolicy {
                            upstream: vec![FAKE_UPSTREAM.parse().unwrap()],
                            ..DnsPolicy::default()
                        },
                        response: Default::default(),
                        quic: Default::default(),
                        tls: TlsPolicy {
                            no_intercept: vec!["files.test".to_string()],
                            ..Default::default()
                        },
                    }
                })),
            )
            .expect("set no-intercept policy");
        assert_eq!(report["generation"], 14);
        let (ok, out) = probe("/tmp/req-secret.txt");
        assert!(
            ok && out.contains("200 OK") && out.contains("classified"),
            "excluded host must splice opaque: {out:?}"
        );

        // A daemon crash keeps enforcement: runtimes survive with their
        // kernel state, the orphaned netd exits on EOF, and boot repushes
        // every live document before serving.
        daemon.kill();
        let freed = std::time::Instant::now();
        while freed.elapsed() < Duration::from_secs(10) {
            let output = std::process::Command::new("ss")
                .args(["-ulnH"])
                .output()
                .expect("ss");
            if !String::from_utf8_lossy(&output.stdout).contains("10.200.0.2:53") {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        daemon.start_with_env(&[("ENCLAVE_NETD_BIN", netd.as_str())], &[]);
        let client = Client::new(socket_dir.join("manager.sock"));
        // The profile bundle is still filed's policy across the
        // restart, so the recovery probe uses its admitted name; the
        // repush re-expands the profile before recompiling, so the
        // deny survives the restart with the policy.
        let (after_crash, after_crash_out) =
            exec_in(&client, "filed", &["busybox", "nslookup", "server.test"]);
        assert!(
            after_crash,
            "repush must restore resolution: {after_crash_out}"
        );
        assert_eq!(extract_address(&after_crash_out), server_ip);
        let report = set_policy(&client, &deny_all_bundle());
        assert_eq!(report["generation"], 14);

        // N3-H: expired rules match nothing. The temporary allow for
        // the public name lapsed before the test ran, while the live
        // control rule still admits; the effective view flags it.
        let mut expiring = allow_bundle(FAKE_NAME, FAKE_UPSTREAM.parse().unwrap(), "10.200.0.0/24");
        let mut temp = raw_allow_rule("temp", &["pub.test"], &[]);
        temp.expires_at = Some("2001-01-01T00:00:00Z".to_string());
        expiring
            .layers
            .get_mut(&Layer::Workspace)
            .expect("workspace")
            .rules
            .push(temp);
        let report = set_policy(&client, &expiring);
        assert_eq!(report["generation"], 15);
        let (ok, _) = exec_in(&client, "app", &["busybox", "nslookup", "pub.test"]);
        assert!(!ok, "expired allow must not resolve");
        let (ok, out) = exec_in(&client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(ok, "live control must resolve: {out}");
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network?effective=1")
            .expect("show effective");
        assert!(
            shown["effective"]["rules"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .any(|rule| rule["id"] == "temp" && rule["expired"] == true),
            "effective view must flag the lapse: {shown}"
        );
    }));

    // The daemon restarted mid-test, so the pre-restart client handle is
    // dead; reconnect for teardown. The SIGKILL also reparented the
    // session helpers to init, and they drain slower than the cgroup
    // removal budget after the runtime dies; stop converges on retry, so
    // stuck workspaces are stopped directly before the sandbox destroy.
    let client = Client::new(socket_dir.join("manager.sock"));
    for workspace in ["app", "filed"] {
        for attempt in 0..4 {
            let stopped: Result<serde_json::Value, _> = client.post(
                &format!("/v1/sandboxes/netpol/workspaces/{workspace}/stop"),
                Some(&serde_json::json!({})),
            );
            if stopped.is_ok() {
                break;
            }
            assert!(attempt < 3, "stop must converge: {stopped:?}");
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
    }
    client
        .delete("/v1/sandboxes/netpol")
        .expect("destroy sandbox");
    daemon.cli_ok(&["daemon", "stop"]);
    // `netd` is the daemon's child (every set went over HTTP), so it
    // exits with the daemon; the tag kill below only reaps strays from a
    // failed run, matched by the unique state tag.
    let _ = std::process::Command::new("pkill")
        .args(["-9", "-f", tag.as_str()])
        .output();
    std::thread::sleep(Duration::from_secs(1));
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}
