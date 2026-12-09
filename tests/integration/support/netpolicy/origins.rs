use std::io::{Read, Write};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::helpers::{FAKE_NAME, FAKE_UPSTREAM};

pub(crate) struct FakeUpstream {
    stop: Arc<AtomicBool>,
    queries: Arc<std::sync::atomic::AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeUpstream {
    pub(crate) fn start(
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

    pub(crate) fn query_count(&self) -> usize {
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
pub(crate) struct EchoServer {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl EchoServer {
    pub(crate) fn start(ports: &[u16]) -> Self {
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
pub(crate) struct IdleStub {
    stop: Arc<AtomicBool>,
}

impl IdleStub {
    pub(crate) fn start(port: u16) -> Self {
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
/// two resolves and connects fresh . Test-scoped like the echo.
pub(crate) struct MiniRedirect {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MiniRedirect {
    pub(crate) fn start(ip: &str, port: u16, target: &str) -> Self {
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
pub(crate) const FEED_KEY_B64: &str = "RWSF9LoKT2+G62LQNX+4jQCQjo7N5+mQ7RETEodKeVSS0rkJp0hPqSka";
pub(crate) const FEED_V1: &str = "evil.test\n";
pub(crate) const FEED_SIG_V1: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G6yefh/nPt2lc8rjCWM3+v/dbjui4PrIM/aKf36CVVe8fxMIMwTFEUAjdSg6ax6y3MdoE+OsITTaNEpPz6qwhBwA=\ntrusted comment: timestamp:1796434308\tfile:feed.txt\thashed\nRDllGi/slS+iDCmC1652gQn1QSWoXwDLEwWb186gTtOpSBaOUtN/WOp+YMPwYJkTHxb4MHaaAuomjBCP4M1MAA==\n";
pub(crate) const FEED_V2: &str = "evil.test\ntracker.test\n";
pub(crate) const FEED_SIG_V2: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G634lZQwvYGY1ZNfEx2An0Pak3j6gtVzdAZ0/WB5U7vjVwJmPAFoVphx3+qwjtrekRLc/vcy1HZA52NwGWHrSigQ=\ntrusted comment: timestamp:1796434317\tfile:feed2.txt\thashed\n5VcvXd3ylRydKE3jwiqFFKXi8bc4HtZo1aHDh+/J8G9fiiB9bO6FspYiNODQaBO0UhaPlfEwTTsOFrsDxWqqDg==\n";
pub(crate) const FEED_EMPTY_SIG: &str = "untrusted comment: signature from minisign secret key\nRUSF9LoKT2+G62ETVNyapngu+8DMA0heq4wJLp6F8uCUQwZMlZ1220QK4dtWRi3Ls1owlcfFcKrYZ28Icq31hzWMZtERWdGtcQE=\ntrusted comment: timestamp:1796434891\tfile:empty.txt\thashed\nA7YhS61VBrivSMeoX92JRcBULN6vkYMbC2zUghJQLiEH2ZFBOEiHQuLlVcKjdh3n81DavT82emN3TnCEpyF8Cg==\n";

/// A mutable feed origin: serves `/feed.txt` (+ etag/304) and
/// `/feed.txt.minisig` from memory so the test can publish, poison,
/// and shrink the feed mid-run.
pub(crate) struct FeedOrigin {
    addr: std::net::SocketAddr,
    body: Arc<std::sync::Mutex<String>>,
    sig: Arc<std::sync::Mutex<String>>,
    etag: Arc<std::sync::Mutex<String>>,
}

impl FeedOrigin {
    pub(crate) fn start(body: &str, sig: &str) -> Self {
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

    pub(crate) fn publish(&self, body: &str, sig: &str, etag: &str) {
        *self.body.lock().unwrap() = body.to_string();
        *self.sig.lock().unwrap() = sig.to_string();
        *self.etag.lock().unwrap() = etag.to_string();
    }

    pub(crate) fn url(&self) -> String {
        format!("http://{}/feed.txt", self.addr)
    }
}

/// A TLS origin on the bridge, port 443, presenting a leaf for
/// `files.test` issued by the Enclave CA itself (so the MITM's
/// upstream leg verifies it through `ENCLAVE_EXTRA_ROOTS`). Records
/// every decrypted request target it sees, proving what the filter
/// forwarded versus denied.
pub(crate) struct TlsOrigin {
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

impl TlsOrigin {
    pub(crate) fn start(state: &std::path::Path) -> Self {
        let ca_paths = (
            state.join("network").join("ca.crt"),
            state.join("network").join("ca.key"),
        );
        Self::start_on(&ca_paths, "10.200.0.2", 443)
    }

    /// An origin on `ip`:`port` with a leaf from `ca_paths`: a
    /// foreign CA's leaf fails the proxy's upstream verification.
    pub(crate) fn start_on(
        ca_paths: &(std::path::PathBuf, std::path::PathBuf),
        ip: &str,
        port: u16,
    ) -> Self {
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

    pub(crate) fn saw(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// A keep-alive HTTP origin on the bridge, port 80: serves /pub/**
/// with 200 and everything else with 404, so the only way to see a
/// 403 is the T4 filter denying first. Binds netd's bridge address
/// (the echo server holds the gateway's :80 for the whole test).
pub(crate) const ORIGIN_IP: &str = "10.200.0.2";
pub(crate) struct MiniOrigin;

impl MiniOrigin {
    pub(crate) fn start() -> Self {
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
