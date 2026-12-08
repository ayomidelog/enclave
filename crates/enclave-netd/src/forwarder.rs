//! Monitor-only DNS forwarder: relay everything, log every name.
//!
//! Each query is parsed just far enough to log it (name, type), forwarded
//! to the first answering upstream untouched, and the upstream's answer is
//! relayed back byte-for-byte. Nothing is ever blocked: malformed packets
//! are dropped (there is no valid answer to give), and upstream failures
//! become SERVFAIL so clients fail fast instead of hanging.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use enclave_netpolicy::rule::Protocol;

use super::control::ForwarderStats;
use super::dns_wire;
use super::record::DecisionRecord;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PACKET: usize = 4096;
const MAX_TCP_MESSAGE: usize = 65535;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Concurrent DNS-over-TCP connections per forwarder, and their maximum
/// lifetime. Without both, trickle-held connections accumulate one
/// blocked thread each without bound.
const MAX_TCP_CONNS: usize = 128;
const TCP_CONN_LIFETIME: Duration = Duration::from_secs(120);
/// Records buffered while the daemon catches up; past this, DNS keeps
/// working and the drops are counted in [`ForwarderStats`].
pub const RECORD_CHANNEL_CAP: usize = 4096;

pub struct Forwarder {
    listen: SocketAddr,
    upstreams: Vec<SocketAddr>,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    shutdown: Arc<AtomicBool>,
    enforcer: Option<Arc<super::enforce::Enforcer>>,
    tcp_conns: Arc<std::sync::atomic::AtomicUsize>,
}

impl Forwarder {
    pub fn new(
        listen: SocketAddr,
        upstreams: Vec<SocketAddr>,
        records: mpsc::SyncSender<DecisionRecord>,
        stats: Arc<Mutex<ForwarderStats>>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            listen,
            upstreams,
            records,
            stats,
            shutdown,
            enforcer: None,
            tcp_conns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Attach policy enforcement: queries from workspaces with a pushed
    /// policy evaluate at T2, while everyone else forwards unfiltered.
    pub fn set_enforcer(&mut self, enforcer: Arc<super::enforce::Enforcer>) {
        self.enforcer = Some(enforcer);
    }

    /// Bind the UDP and TCP sockets. Binding happens before the control
    /// channel reports ready, so `Ready` means DNS is actually up.
    /// `SO_REUSEADDR` lets a restarted `netd` reclaim the port while the
    /// previous generation's connections drain.
    pub fn bind(&self) -> anyhow::Result<(UdpSocket, TcpListener)> {
        let udp = reuse_socket(socket2::Type::DGRAM, self.listen)?;
        let udp = UdpSocket::from(udp);
        udp.set_read_timeout(Some(POLL_INTERVAL))?;
        let bound = udp.local_addr()?;
        let tcp = reuse_socket(socket2::Type::STREAM, bound)?;
        let tcp = TcpListener::from(tcp);
        tcp.set_nonblocking(true)?;
        Ok((udp, tcp))
    }

    /// Serve on already-bound sockets until the shutdown flag is set.
    pub fn serve_on(&self, udp: UdpSocket, tcp: TcpListener) -> anyhow::Result<()> {
        let shared = self.shared_state();
        let tcp_thread = std::thread::Builder::new()
            .name("netd-dns-tcp".to_string())
            .spawn(move || shared.serve_tcp(tcp))
            .map_err(|error| anyhow::anyhow!("failed to spawn TCP loop: {error}"))?;
        self.serve_udp(udp);
        let _ = tcp_thread.join();
        Ok(())
    }

    fn shared_state(&self) -> Shared {
        Shared {
            upstreams: self.upstreams.clone(),
            records: self.records.clone(),
            stats: Arc::clone(&self.stats),
            shutdown: Arc::clone(&self.shutdown),
            enforcer: self.enforcer.clone(),
            tcp_conns: Arc::clone(&self.tcp_conns),
        }
    }

    fn serve_udp(&self, socket: UdpSocket) {
        let shared = self.shared_state();
        let mut buffer = vec![0u8; MAX_PACKET];
        while !self.shutdown.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buffer) {
                Ok((length, peer)) => {
                    if let Some(response) =
                        shared.handle_query(&buffer[..length], peer, Protocol::Udp)
                    {
                        if let Err(error) = socket.send_to(&response, peer) {
                            eprintln!("netd: failed to answer {peer}: {error}");
                        }
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) => {
                    eprintln!("netd: UDP receive failed: {error}");
                    // Persistent errors (e.g. EMFILE) would otherwise spin
                    // this loop logging at full speed.
                    std::thread::sleep(POLL_INTERVAL);
                }
            }
        }
    }
}

#[derive(Clone)]
struct Shared {
    upstreams: Vec<SocketAddr>,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    shutdown: Arc<AtomicBool>,
    enforcer: Option<Arc<super::enforce::Enforcer>>,
    tcp_conns: Arc<std::sync::atomic::AtomicUsize>,
}

impl Shared {
    fn serve_tcp(&self, listener: TcpListener) {
        while !self.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let shared = self.clone();
                    if shared
                        .tcp_conns
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                        >= MAX_TCP_CONNS
                    {
                        shared
                            .tcp_conns
                            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        eprintln!("netd: too many concurrent TCP connections; refusing {peer}");
                        continue;
                    }
                    let counter = Arc::clone(&shared.tcp_conns);
                    let counter_on_error = Arc::clone(&shared.tcp_conns);
                    if std::thread::Builder::new()
                        .name("netd-dns-conn".to_string())
                        .spawn(move || {
                            struct Slot(Arc<std::sync::atomic::AtomicUsize>);
                            impl Drop for Slot {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                                }
                            }
                            let _slot = Slot(counter);
                            shared.serve_tcp_conn(stream, peer)
                        })
                        .is_err()
                    {
                        counter_on_error.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        eprintln!("netd: failed to spawn TCP connection thread");
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL_INTERVAL);
                }
                Err(error) => {
                    eprintln!("netd: TCP accept failed: {error}");
                    std::thread::sleep(POLL_INTERVAL);
                }
            }
        }
    }

    fn serve_tcp_conn(&self, mut stream: TcpStream, peer: SocketAddr) {
        stream.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok();
        let mut length = [0u8; 2];
        let deadline = Instant::now() + TCP_CONN_LIFETIME;
        while !self.shutdown.load(Ordering::Relaxed) && Instant::now() < deadline {
            if stream.read_exact(&mut length).is_err() {
                return;
            }
            let length = u16::from_be_bytes(length) as usize;
            if length == 0 || length > MAX_TCP_MESSAGE {
                self.count_malformed();
                return;
            }
            let mut packet = vec![0u8; length];
            if stream.read_exact(&mut packet).is_err() {
                return;
            }
            let Some(response) = self.handle_query(&packet, peer, Protocol::Tcp) else {
                return;
            };
            let prefix = (response.len() as u16).to_be_bytes();
            if stream.write_all(&prefix).is_err() || stream.write_all(&response).is_err() {
                return;
            }
        }
    }

    /// Parse, forward, relay, and log one query. `None` means drop it: the
    /// packet was malformed (answered never) or every upstream failed and
    /// not even SERVFAIL could be built. Queries from workspaces with a
    /// pushed policy divert to the enforcer before anything else.
    fn handle_query(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
    ) -> Option<Vec<u8>> {
        self.bump(|stats| stats.queries += 1);
        if let Some(enforcer) = self.enforcer.as_ref() {
            match enforcer.policy_for(&peer.ip()) {
                super::enforce::PolicyLookup::Found(policy) => {
                    return enforcer.handle(packet, peer, transport, &self.upstreams, &policy);
                }
                super::enforce::PolicyLookup::Absent => {}
                super::enforce::PolicyLookup::Poisoned => {
                    // Poisoned policy table: fail closed with SERVFAIL
                    // instead of forwarding unfiltered in monitor mode.
                    eprintln!("netd: policy table poisoned; SERVFAIL for {peer}");
                    self.bump(|stats| stats.upstream_errors += 1);
                    return dns_wire::server_failure(packet);
                }
            }
        }
        let Some(query) = dns_wire::parse_query(packet) else {
            self.count_malformed();
            return None;
        };
        let started = Instant::now();
        let mut used = self.upstreams.first().copied();
        let mut response = None;
        for upstream in &self.upstreams {
            let attempt = match transport {
                Protocol::Tcp => forward_tcp(packet, *upstream),
                _ => forward_udp(packet, *upstream),
            };
            if attempt.is_some() {
                used = Some(*upstream);
                response = attempt;
                break;
            }
        }
        let (response, failed) = match response {
            Some(response) => (response, false),
            None => {
                self.bump(|stats| stats.upstream_errors += 1);
                (dns_wire::server_failure(packet)?, true)
            }
        };
        // A truncated reply cannot be trusted for logging; relay it anyway.
        let mut record = DecisionRecord::monitor_dns(
            query.name,
            query.qtype,
            peer.ip(),
            transport,
            used.unwrap_or(peer),
        );
        record.upstream_ms = Some(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
        record.answers = dns_wire::sniff_addresses(&response)
            .iter()
            .map(ToString::to_string)
            .collect();
        if failed {
            record.answers.clear();
        }
        self.emit(record);
        self.bump(|stats| stats.forwarded += 1);
        Some(response)
    }

    fn emit(&self, record: DecisionRecord) {
        if self.records.try_send(record).is_err() {
            self.bump(|stats| stats.records_dropped += 1);
        }
    }

    fn count_malformed(&self) {
        self.bump(|stats| stats.dropped_malformed += 1);
    }

    fn bump(&self, update: impl FnOnce(&mut ForwarderStats)) {
        if let Ok(mut stats) = self.stats.lock() {
            update(&mut stats);
        }
    }
}

fn reuse_socket(kind: socket2::Type, addr: SocketAddr) -> anyhow::Result<socket2::Socket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, kind, None)?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    if kind == socket2::Type::STREAM {
        socket.listen(128)?;
    }
    Ok(socket)
}

pub(crate) fn forward_udp(packet: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    // Dual-stack first so v6 upstreams from resolv.conf work; v4-only
    // kernels fall back instead of failing every query.
    let socket = UdpSocket::bind("[::]:0")
        .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
        .ok()?;
    socket.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
    // Connected: ICMP refusal surfaces immediately instead of lingering to
    // the timeout, and only the upstream's packets are delivered.
    socket.connect(upstream).ok()?;
    socket.send(packet).ok()?;
    let mut buffer = vec![0u8; MAX_PACKET];
    let length = socket.recv(&mut buffer).ok()?;
    let response = &buffer[..length];
    // The ephemeral port already demultiplexes, but a stray packet must not
    // be relayed as this query's answer: validate id, flags, and question
    // against the query we sent (dns_wire::is_response_to).
    let query = dns_wire::parse_query(packet)?;
    if dns_wire::is_response_to(response, &query) {
        Some(response.to_vec())
    } else {
        None
    }
}

pub(crate) fn forward_tcp(packet: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&upstream, UPSTREAM_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
    stream
        .write_all(&(packet.len() as u16).to_be_bytes())
        .ok()?;
    stream.write_all(packet).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_TCP_MESSAGE {
        return None;
    }
    let mut response = vec![0u8; length];
    stream.read_exact(&mut response).ok()?;
    // Same validation as UDP: never trust a reply merely for arriving
    // first on this connection.
    let query = dns_wire::parse_query(packet)?;
    if dns_wire::is_response_to(&response, &query) {
        Some(response)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::UdpSocket;

    fn test_forwarder(upstreams: Vec<SocketAddr>) -> (Forwarder, mpsc::Receiver<DecisionRecord>) {
        let (send, recv) = mpsc::sync_channel(16);
        let forwarder = Forwarder::new(
            "127.0.0.1:0".parse().unwrap(),
            upstreams,
            send,
            Arc::new(Mutex::new(ForwarderStats::default())),
            Arc::new(AtomicBool::new(false)),
        );
        (forwarder, recv)
    }

    fn query_packet() -> Vec<u8> {
        let mut packet = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        packet.extend_from_slice(b"\x07example\x03com\x00");
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        packet
    }

    /// A fake upstream: answers one query with a canned A record, then exits.
    fn fake_upstream(answer_ip: [u8; 4]) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind upstream");
        let address = socket.local_addr().expect("upstream addr");
        let thread = std::thread::spawn(move || {
            let mut buffer = vec![0u8; MAX_PACKET];
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                return;
            };
            let mut response = Vec::from(&buffer[..length]);
            response[2] = 0x81;
            response[3] = 0x80;
            response[7] = 0x01;
            response.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
            ]);
            response.extend_from_slice(&answer_ip);
            let _ = socket.send_to(&response, peer);
        });
        (address, thread)
    }

    #[test]
    fn queries_relay_byte_identical_answers_and_log_the_name() {
        let (upstream, upstream_thread) = fake_upstream([93, 184, 216, 34]);
        let (forwarder, records) = test_forwarder(vec![upstream]);
        let bound = forwarder
            .shared_state()
            .upstreams
            .first()
            .copied()
            .expect("upstream");
        assert_eq!(bound, upstream);

        let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let packet = query_packet();
        let response = forwarder
            .shared_state()
            .handle_query(&packet, peer, Protocol::Udp)
            .expect("relayed");
        // Question echoed, one answer appended by the fake upstream.
        assert_eq!(&response[0..2], &[0x12, 0x34]);
        assert_eq!(&response[12..12 + 13 + 4], &packet[12..]);
        assert!(response.len() > packet.len());

        let record = records
            .recv_timeout(Duration::from_secs(5))
            .expect("one record");
        assert_eq!(record.name.as_deref(), Some("example.com"));
        assert_eq!(record.qtype, Some(1));
        assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
        assert!(record.upstream_ms.is_some());
        upstream_thread.join().expect("upstream exits");
    }

    #[test]
    fn restarted_generations_reclaim_the_port_during_drain() {
        let (first, _) = test_forwarder(vec!["127.0.0.1:53".parse().unwrap()]);
        let (udp, tcp) = first.bind().expect("first bind");
        let addr = udp.local_addr().expect("bound addr");
        drop((udp, tcp));
        // Park the port in TIME_WAIT the way a drained connection does: an
        // outbound socket bound here, connected, and closed first, so this
        // side holds the wait state on the tuple.
        let sink = TcpListener::bind("127.0.0.1:0").expect("sink");
        let probe = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .expect("probe");
        // Like every forwarder socket, so the wait state below is one a
        // restart is entitled to reclaim.
        probe.set_reuse_address(true).expect("probe reuse");
        probe.bind(&addr.into()).expect("probe bind");
        probe
            .connect(&sink.local_addr().expect("sink addr").into())
            .expect("probe connect");
        let _accepted = sink.accept().expect("sink accept");
        drop(probe);
        // Control: without SO_REUSEADDR the wait state really does refuse
        // the port, so the reclaim below proves something.
        let bare =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("bare");
        assert!(
            bare.bind(&addr.into()).is_err(),
            "expected TIME_WAIT to refuse a bare rebind"
        );
        let (send, _) = mpsc::sync_channel(1);
        let second = Forwarder::new(
            addr,
            Vec::new(),
            send,
            Arc::new(Mutex::new(ForwarderStats::default())),
            Arc::new(AtomicBool::new(false)),
        );
        let (udp, _) = second.bind().expect("rebind during drain");
        assert_eq!(udp.local_addr().expect("addr").port(), addr.port());
    }

    #[test]
    fn malformed_packets_are_dropped_and_counted() {
        let (forwarder, records) = test_forwarder(vec!["127.0.0.1:53".parse().unwrap()]);
        let shared = forwarder.shared_state();
        let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        assert!(shared.handle_query(&[0x00], peer, Protocol::Udp).is_none());
        assert!(shared
            .handle_query(&[0u8; 12], peer, Protocol::Udp)
            .is_none());
        assert!(records.try_recv().is_err());
        let stats = forwarder.stats.lock().expect("stats");
        assert_eq!(stats.dropped_malformed, 2);
        assert_eq!(stats.queries, 2);
    }

    #[test]
    fn dead_upstreams_become_servfail_without_answers() {
        // A closed UDP port refuses fast (ICMP port unreachable), so the
        // 5s upstream timeout never fires here.
        let probe = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let dead = probe.local_addr().expect("addr");
        drop(probe);
        let (forwarder, records) = test_forwarder(vec![dead]);
        let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let response = forwarder
            .shared_state()
            .handle_query(&query_packet(), peer, Protocol::Udp)
            .expect("servfail");
        assert_eq!(response[3] & 0x0f, 2);
        let record = records
            .recv_timeout(Duration::from_secs(5))
            .expect("record");
        assert!(record.answers.is_empty());
        let stats = forwarder.stats.lock().expect("stats");
        assert_eq!(stats.upstream_errors, 1);
    }
}
