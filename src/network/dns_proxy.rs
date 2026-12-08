//! Policy-enforcing DNS proxy shared by all workspaces.
//!
//! Workspaces whose policy needs the proxy resolve through the gateway
//! address, where this server answers from one socket with a per-workspace
//! view keyed by the querier's source IP. Allowed names are forwarded
//! upstream and their answers relayed, while the returned IPv4 addresses are
//! installed into the workspace's nft timeout sets with a TTL-bounded
//! lifetime. Anything else gets REFUSED, logged, and published as a
//! `network.denied` event.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::policy::{EgressAction, PolicyDefault, WorkspaceNetworkPolicy};
use super::{dns, ipam, nft};
use enclave_netd::dns_wire as dns_codec;

const VIEW_TTL: Duration = Duration::from_secs(30);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TTL_SECS: u64 = 300;
const MIN_TTL_SECS: u64 = 30;
const MAX_PACKET: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
}

#[derive(Debug, Clone)]
struct View {
    sandbox: String,
    workspace: String,
    workspace_id: String,
    pid: u32,
    pid_starttime_ticks: Option<u64>,
    policy: WorkspaceNetworkPolicy,
    sets: Vec<(String, String)>,
    deny_patterns: Vec<String>,
    fetched_at: Instant,
}

/// Deny-event batching: the first deny in a window publishes
/// immediately, further denies for the same name suppress into a
/// count that rides on the next window's event.
const DENY_WINDOW: Duration = Duration::from_secs(10);
const DENY_WINDOWS_CAP: usize = 4096;

struct DenyWindow {
    started: Instant,
    suppressed: u64,
}

struct ProxyState {
    running: bool,
    state_dir: Option<PathBuf>,
    broker: Option<Arc<crate::daemon::events::EventBroker>>,
    views: HashMap<IpAddr, View>,
    deny_windows: HashMap<(String, String, String), DenyWindow>,
}

impl ProxyState {
    fn new() -> Self {
        Self {
            running: false,
            state_dir: None,
            broker: None,
            views: HashMap::new(),
            deny_windows: HashMap::new(),
        }
    }
}

static STATE: OnceLock<Mutex<ProxyState>> = OnceLock::new();

fn state() -> &'static Mutex<ProxyState> {
    STATE.get_or_init(|| Mutex::new(ProxyState::new()))
}

fn lock() -> std::sync::MutexGuard<'static, ProxyState> {
    state().lock().unwrap_or_else(|error| error.into_inner())
}

/// Hand the proxy the daemon's event broker. Called once at daemon startup.
///
/// Without a broker the proxy still enforces and logs, but denials are not
/// published as events, which is the case for daemon-less local applies.
pub fn set_event_broker(broker: Arc<crate::daemon::events::EventBroker>) {
    lock().broker = Some(broker);
}

/// Start the proxy if it is not running yet.
///
/// Binding fails loudly when the gateway address is unavailable: a policy
/// that needs the proxy cannot be enforced without it, so the apply that led
/// here must fail rather than run unfiltered.
pub fn ensure_running(state_dir: &std::path::Path) -> anyhow::Result<()> {
    // Serialize first-time starts so concurrent applies cannot double-bind,
    // and only publish running=true after both threads exist: a spawn
    // failure must error the apply, never leave a dead proxy marked live
    // (that would silently disable DNS filtering for every later policy).
    static ENSURE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let _ensure = ENSURE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    {
        let mut guard = lock();
        if guard.running {
            return Ok(());
        }
        guard.state_dir = Some(state_dir.to_path_buf());
    }
    let address = SocketAddr::new(IpAddr::V4(gateway()), 53);
    let udp = UdpSocket::bind(address).map_err(|error| dns_bind_error(address, error))?;
    let tcp =
        std::net::TcpListener::bind(address).map_err(|error| dns_bind_error(address, error))?;
    std::thread::Builder::new()
        .name("enclave-dns-proxy-udp".to_string())
        .spawn(move || serve_udp(udp))
        .map_err(|error| dns_bind_error(address, error))?;
    std::thread::Builder::new()
        .name("enclave-dns-proxy-tcp".to_string())
        .spawn(move || serve_tcp(tcp))
        .map_err(|error| dns_bind_error(address, error))?;
    lock().running = true;
    Ok(())
}

fn dns_bind_error(address: SocketAddr, error: std::io::Error) -> anyhow::Error {
    crate::error::coded(
        crate::error::ErrorCode::NetworkPolicyUnsupported,
        format!("DNS proxy cannot bind {address}: {error}"),
    )
}

/// Whether the proxy sockets are bound and serving.
pub fn is_running() -> bool {
    lock().running
}

/// Drop cached views for one workspace, e.g. after a policy change or stop.
pub fn invalidate_workspace(workspace_id: &str) {
    lock()
        .views
        .retain(|_, view| view.workspace_id != workspace_id);
}

fn gateway() -> Ipv4Addr {
    ipam::GATEWAY_IP
        .parse()
        .expect("gateway IP is a valid address")
}

fn serve_udp(socket: UdpSocket) {
    let mut buffer = vec![0u8; MAX_PACKET];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, peer)) => {
                if let Some(response) = handle_query(&buffer[..length], peer.ip(), false) {
                    if let Err(error) = socket.send_to(&response, peer) {
                        tracing::warn!("DNS proxy failed to answer {peer}: {error}");
                    }
                }
            }
            Err(error) => {
                tracing::warn!("DNS proxy UDP receive failed: {error}");
            }
        }
    }
}

/// Concurrent DNS-over-TCP connections served at once. Stalled workspace
/// clients otherwise accumulate one blocked thread each without bound
/// (the fd channel caps at 32 for the same reason).
const MAX_TCP_CONNS: usize = 64;

fn serve_tcp(listener: std::net::TcpListener) {
    static ACTIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if ACTIVE.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= MAX_TCP_CONNS {
                    ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    tracing::warn!("DNS proxy TCP refused: too many concurrent connections");
                    continue;
                }
                if std::thread::Builder::new()
                    .name("enclave-dns-proxy-conn".to_string())
                    .spawn(move || {
                        struct Slot;
                        impl Drop for Slot {
                            fn drop(&mut self) {
                                ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                        let _slot = Slot;
                        serve_tcp_conn(stream)
                    })
                    .is_err()
                {
                    ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    tracing::warn!("DNS proxy TCP thread spawn failed");
                }
            }
            Err(error) => tracing::warn!("DNS proxy TCP accept failed: {error}"),
        }
    }
}

fn serve_tcp_conn(mut stream: std::net::TcpStream) {
    // Per-read/write timeouts so a trickling or stalled client cannot
    // hold the connection thread forever.
    let io_timeout = std::time::Duration::from_secs(10);
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
    let peer = stream.peer_addr().map(|peer| peer.ip()).ok();
    let mut length = [0u8; 2];
    while stream.read_exact(&mut length).is_ok() {
        let length = u16::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_PACKET {
            return;
        }
        let mut packet = vec![0u8; length];
        if stream.read_exact(&mut packet).is_err() {
            return;
        }
        let response = peer
            .and_then(|ip| handle_query(&packet, ip, true))
            .unwrap_or_default();
        if response.is_empty() {
            return;
        }
        let prefix = (response.len() as u16).to_be_bytes();
        if stream.write_all(&prefix).is_err() || stream.write_all(&response).is_err() {
            return;
        }
    }
}

fn handle_query(packet: &[u8], source: IpAddr, via_tcp: bool) -> Option<Vec<u8>> {
    let query = dns_codec::parse_query(packet)?;
    let view = match view_for(source) {
        Some(view) => view,
        None => {
            record(VerdictRecord {
                sandbox: None,
                workspace: None,
                name: &query.name,
                qtype: query.qtype,
                verdict: Verdict::Deny,
                addresses: Vec::new(),
                source,
                via_tcp,
            });
            return dns_codec::refused_response(packet);
        }
    };
    if matches_pattern(&view.deny_patterns, &query.name) {
        record(VerdictRecord {
            sandbox: Some(&view.sandbox),
            workspace: Some(&view.workspace),
            name: &query.name,
            qtype: query.qtype,
            verdict: Verdict::Deny,
            addresses: Vec::new(),
            source,
            via_tcp,
        });
        return dns_codec::refused_response(packet);
    }
    // Default-allow admits unlisted names (deny patterns already refused
    // above); refusing them here because FQDN sets exist contradicted the
    // T1 default for direct-IP traffic. Sniffed addresses still install
    // only into the sets a name matches.
    let allowed =
        matches_sets(&view.sets, &query.name) || view.policy.default == PolicyDefault::Allow;
    if !allowed {
        record(VerdictRecord {
            sandbox: Some(&view.sandbox),
            workspace: Some(&view.workspace),
            name: &query.name,
            qtype: query.qtype,
            verdict: Verdict::Deny,
            addresses: Vec::new(),
            source,
            via_tcp,
        });
        return dns_codec::refused_response(packet);
    }
    let upstreams = upstreams_for(&view.policy);
    let response = forward(packet, &upstreams, via_tcp)?;
    let records = dns_codec::sniff_a_records(&response);
    // Rebinding guard, mirroring the netd enforcer: unusable answers always
    // drop, private answers drop unless an egress rule explicitly lists
    // that address or a covering CIDR. Without it, a name we allowed could
    // install loopback/link-local/CGNAT addresses (e.g. cloud metadata)
    // into the workspace's allow sets.
    if records.iter().any(|record| {
        let addr = IpAddr::V4(record.address);
        dns_codec::is_unusable_answer_ip(&addr)
            || (dns_codec::is_private_answer_ip(&addr)
                && !legacy_rebinding_excepted(&view.policy, &addr))
    }) {
        record(VerdictRecord {
            sandbox: Some(&view.sandbox),
            workspace: Some(&view.workspace),
            name: &query.name,
            qtype: query.qtype,
            verdict: Verdict::Deny,
            addresses: Vec::new(),
            source,
            via_tcp,
        });
        return dns_codec::server_failure(packet);
    }
    if !records.is_empty() {
        let ttl = records
            .iter()
            .map(|record| record.ttl_secs as u64)
            .min()
            .unwrap_or(MAX_TTL_SECS)
            .clamp(MIN_TTL_SECS, MAX_TTL_SECS);
        let ips: Vec<String> = records
            .iter()
            .map(|record| record.address.to_string())
            .collect();
        for set in sets_for(&view.sets, &query.name) {
            if let Err(error) = nft::allow_fqdn_ips(view.pid, set, &ips, ttl) {
                tracing::warn!(
                    "DNS proxy failed to install {} into {set}: {error:#}",
                    ips.join(",")
                );
            }
        }
        if view.policy.dns.log_queries {
            record(VerdictRecord {
                sandbox: Some(&view.sandbox),
                workspace: Some(&view.workspace),
                name: &query.name,
                qtype: query.qtype,
                verdict: Verdict::Allow,
                addresses: ips,
                source,
                via_tcp,
            });
        }
    } else if view.policy.dns.log_queries {
        record(VerdictRecord {
            sandbox: Some(&view.sandbox),
            workspace: Some(&view.workspace),
            name: &query.name,
            qtype: query.qtype,
            verdict: Verdict::Allow,
            addresses: Vec::new(),
            source,
            via_tcp,
        });
    }
    Some(response)
}

fn view_for(source: IpAddr) -> Option<View> {
    let state_dir = lock().state_dir.clone()?;
    if let Some(view) = lock().views.get(&source) {
        // A cached view is only valid while the recorded runtime is still
        // the live process at that pid: an IP reused within the TTL must
        // not inherit the previous workspace's policy or pid.
        let pid_live =
            crate::workspace::session::process_matches(view.pid, view.pid_starttime_ticks);
        if view.fetched_at.elapsed() < VIEW_TTL && pid_live {
            return Some(view.clone());
        }
    }
    let found = lookup_view(&state_dir, source)?;
    lock().views.insert(source, found.clone());
    Some(found)
}

fn lookup_view(state_dir: &std::path::Path, source: IpAddr) -> Option<View> {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.assigned_ip.as_deref() == Some(&source.to_string()) {
                    hit = Some((
                        sandbox.metadata.name.clone(),
                        workspace.name.clone(),
                        workspace.id.clone(),
                        workspace.workspace_path.clone(),
                        workspace.runtime_pid,
                        workspace.runtime_starttime_ticks,
                    ));
                    break;
                }
            }
        }
        Ok(hit)
    })
    .ok()??;
    let (sandbox, workspace, workspace_id, workspace_path, pid, pid_starttime_ticks) = found;
    let pid = pid?;
    let policy = WorkspaceNetworkPolicy::read(std::path::Path::new(&workspace_path)).ok()?;
    let sets = nft::fqdn_sets(&policy);
    let mut deny_patterns = Vec::new();
    for rule in &policy.egress {
        if rule.action != EgressAction::Deny {
            continue;
        }
        for target in &rule.to {
            if target.contains('/') || target.parse::<IpAddr>().is_ok() {
                continue;
            }
            deny_patterns.push(target.clone());
        }
    }
    Some(View {
        sandbox,
        workspace,
        workspace_id,
        pid,
        pid_starttime_ticks,
        policy,
        sets,
        deny_patterns,
        fetched_at: Instant::now(),
    })
}

fn upstreams_for(policy: &WorkspaceNetworkPolicy) -> Vec<IpAddr> {
    let gateway = IpAddr::V4(gateway());
    if !policy.dns.servers.is_empty() {
        return policy
            .dns
            .servers
            .iter()
            .filter_map(|server| server.parse::<IpAddr>().ok())
            .filter(|server| *server != gateway)
            .collect();
    }
    dns::resolver_ips()
        .into_iter()
        .filter(|server| *server != gateway)
        .collect()
}

fn forward(packet: &[u8], upstreams: &[IpAddr], via_tcp: bool) -> Option<Vec<u8>> {
    for upstream in upstreams {
        let address = SocketAddr::new(*upstream, 53);
        let response = if via_tcp {
            forward_tcp(packet, address)
        } else {
            forward_udp(packet, address)
        };
        if let Some(response) = response {
            return Some(response);
        }
    }
    dns_codec::server_failure(packet)
}

fn forward_udp(packet: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let query = dns_codec::parse_query(packet)?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    // Connected UDP: the kernel drops datagrams from any other sender, so a
    // forged answer cannot win the race to be "first". The TXID/question
    // check then binds the response to this query specifically.
    socket.connect(upstream).ok()?;
    socket.send(packet).ok()?;
    let deadline = Instant::now() + UPSTREAM_TIMEOUT;
    let mut buffer = vec![0u8; MAX_PACKET];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        socket.set_read_timeout(Some(remaining)).ok()?;
        let length = socket.recv(&mut buffer).ok()?;
        let response = &buffer[..length];
        if dns_codec::is_response_to(response, &query) {
            return Some(response.to_vec());
        }
        tracing::debug!("DNS proxy discarded non-matching upstream datagram from {upstream}");
    }
}

fn forward_tcp(packet: &[u8], upstream: SocketAddr) -> Option<Vec<u8>> {
    let mut stream = std::net::TcpStream::connect_timeout(&upstream, UPSTREAM_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
    stream
        .write_all(&(packet.len() as u16).to_be_bytes())
        .ok()?;
    stream.write_all(packet).ok()?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).ok()?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_PACKET {
        return None;
    }
    let mut response = vec![0u8; length];
    stream.read_exact(&mut response).ok()?;
    Some(response)
}

/// Whether `name` matches any allow pattern, exactly or by wildcard suffix.
pub fn matches_sets(sets: &[(String, String)], name: &str) -> bool {
    sets.iter()
        .any(|(pattern, _)| pattern_matches(pattern, name))
}

fn matches_pattern(patterns: &[String], name: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| pattern_matches(pattern, name))
}

fn pattern_matches(pattern: &str, name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => {
            name.len() > suffix.len()
                && name.ends_with(suffix)
                && name[..name.len() - suffix.len()].ends_with('.')
        }
        None => pattern == name,
    }
}

fn sets_for<'a>(sets: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    sets.iter()
        .filter(|(pattern, _)| pattern_matches(pattern, name))
        .map(|(_, set)| set.as_str())
        .collect()
}

/// One proxy verdict to log: attribution, the question, the outcome,
/// and the answering addresses.
struct VerdictRecord<'a> {
    sandbox: Option<&'a str>,
    workspace: Option<&'a str>,
    name: &'a str,
    qtype: u16,
    verdict: Verdict,
    addresses: Vec<String>,
    source: IpAddr,
    via_tcp: bool,
}

fn record(observed: VerdictRecord<'_>) {
    // Decisions land in the shared decision store (attributed by
    // client address on ingest), so the workspace log, the global
    // log, and follow streams all read one history.
    let state_dir = lock().state_dir.clone();
    if let Some(state_dir) = state_dir {
        let transport = if observed.via_tcp {
            enclave_netpolicy::rule::Protocol::Tcp
        } else {
            enclave_netpolicy::rule::Protocol::Udp
        };
        let mut entry = enclave_netd::record::DecisionRecord::monitor_dns(
            observed.name.to_string(),
            observed.qtype,
            observed.source,
            transport,
            std::net::SocketAddr::from(([0, 0, 0, 0], 53)),
        );
        entry.dst_ip = None;
        entry.dst_port = None;
        entry.verdict = match observed.verdict {
            Verdict::Allow => enclave_netd::record::RecordVerdict::Allow,
            Verdict::Deny => enclave_netd::record::RecordVerdict::Deny,
        };
        entry.mode = enclave_netpolicy::policy::Mode::Enforce;
        entry.answers = observed.addresses;
        if let Err(error) = super::decision_log::ingest(&state_dir, entry) {
            tracing::warn!("failed to record DNS decision: {error:#}");
        }
    }
    let mut guard = lock();
    if observed.verdict == Verdict::Deny {
        if let Some(broker) = guard.broker.clone() {
            let key = (
                observed.sandbox.unwrap_or_default().to_string(),
                observed.workspace.unwrap_or_default().to_string(),
                observed.name.to_string(),
            );
            let now = Instant::now();
            let fresh = guard
                .deny_windows
                .get(&key)
                .is_none_or(|window| now.duration_since(window.started) >= DENY_WINDOW);
            if fresh {
                let suppressed = guard
                    .deny_windows
                    .remove(&key)
                    .map(|window| window.suppressed)
                    .unwrap_or(0);
                if guard.deny_windows.len() >= DENY_WINDOWS_CAP {
                    if let Some(victim) = guard.deny_windows.keys().next().cloned() {
                        guard.deny_windows.remove(&victim);
                    }
                }
                guard.deny_windows.insert(
                    key,
                    DenyWindow {
                        started: now,
                        suppressed: 0,
                    },
                );
                broker.publish(
                    enclave_protocol::EventType::NetworkDenied,
                    observed.sandbox.map(str::to_string),
                    observed.workspace.map(str::to_string),
                    None,
                    serde_json::json!({
                        "observed.name": observed.name,
                        "observed.qtype": observed.qtype,
                        "suppressed": suppressed,
                    }),
                );
            } else if let Some(window) = guard.deny_windows.get_mut(&key) {
                window.suppressed += 1;
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/src/network/dns_proxy.rs"]
mod tests;

/// Whether any egress allow rule explicitly lists `addr` (exact or CIDR),
/// which excepts it from the private-answer rebinding drop.
fn legacy_rebinding_excepted(policy: &WorkspaceNetworkPolicy, addr: &IpAddr) -> bool {
    policy.egress.iter().any(|rule| {
        rule.action == EgressAction::Allow
            && rule.to.iter().any(|target| addr_in_target(addr, target))
    })
}

fn addr_in_target(addr: &IpAddr, target: &str) -> bool {
    if let Ok(exact) = target.parse::<IpAddr>() {
        return exact == *addr;
    }
    let Some((network, prefix)) = target.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(prefix)) = (network.parse::<Ipv4Addr>(), prefix.parse::<u32>()) else {
        return false;
    };
    let IpAddr::V4(addr) = addr else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(*addr) & mask == u32::from(network) & mask
}
