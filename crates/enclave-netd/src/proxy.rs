//! Transparent TCP proxy (T3): SNI and HTTP Host enforcement by splice.
//!
//! Workspace 80/443 traffic REDIRECTs here when the policy is `sni` level
//! or above, one listener bound inside each workspace netns. Each
//! REDIRECTed connection is answered in four steps: recover the original
//! destination (`SO_ORIGINAL_DST`), peek the first bytes (TLS ClientHello
//! or HTTP request line), decide by SNI/Host against the workspace
//! policy, and either splice upstream or answer the denial. Splicing
//! preserves end-to-end TLS; only interception terminates it.
//!
//! Direct dials to the same listener are explicit mode (opt-in via
//! `tls.explicit_proxy`): CONNECT tunnels and absolute/origin-form
//! requests name their own destination, resolve it through the
//! enforcer in-process under the workspace's identity (so the real
//! T2 decides and grants), and dial with the same T1 gating.
//! Explicit is
//! always in addition to transparent interception, never instead of
//! it; with the knob off, direct dials refuse, and CONNECT to the
//! transparent path is rejected.
//!
//! The listener lives in the workspace netns because conntrack is
//! per-netns: a cross-namespace DNAT would blind `SO_ORIGINAL_DST` to
//! the real destination. For the same reason the upstream dial leaves
//! from the workspace's own netns (pinned at push time), so T1 still
//! gates the upstream leg: a spoofed SNI to an unlisted IP dies there
//! even without the consistency check. The dial carries the upstream
//! mark so the T3 REDIRECT rules skip it instead of looping it back
//! in. Dials and binds run in the daemon (which passes the finished
//! sockets over the fd channel): this process holds no privilege to
//! join namespaces or mark sockets.
//!
//! In monitor/learn the proxy splices everything and records `would_deny`
//! for what enforce mode would have refused, including malformed input:
//! observation must not break connectivity.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{
    decide, name_admitted, Decision, ListMatcher, NormalizedView, Reason, RequestCtx, Terminal,
    Tier, Verdict,
};
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::peek::{self, PeekResult, Peeked};
use enclave_netpolicy::policy::{HttpResponse, Layer, Mode, TlsResponse};
use enclave_netpolicy::rule::{Action, EnforcementLevel, Protocol};
use enclave_netpolicy::url::{HostRef, RequestScheme, RequestUrl};

use super::control::ForwarderStats;
use super::enforce::{ObservedTable, PolicyTable, WorkspacePolicy};
use super::record::{DecisionRecord, RecordVerdict};

/// In-netns T3 listen port. Mirrors `enclave::network::ipam::NETD_PROXY_PORT`.
pub const PROXY_PORT: u16 = 8443;
/// concurrent proxied connections per workspace.
const MAX_PROXIED_PER_WORKSPACE: usize = 1024;
/// concurrent proxied connections across all workspaces. Each flow
/// holds threads and sockets, so the per-workspace cap alone would
/// let N workspaces exhaust the process.
const MAX_PROXIED_TOTAL: usize = 4096;
/// total budget to complete the peek, drips included.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Timeout for the upstream TCP connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for one explicit-mode candidate dial. Shorter than the
/// transparent connect: several candidates may be tried in turn.
const EXPLICIT_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPT_POLL: Duration = Duration::from_millis(100);

/// TLS `fatal access_denied` alert, sent when the policy answers denied
/// handshakes with an alert instead of a bare close.
const TLS_ALERT_ACCESS_DENIED: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31];

#[derive(Clone)]
pub struct Proxy {
    policies: PolicyTable,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    observed: Arc<ObservedTable>,
    shutdown: Arc<AtomicBool>,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    listeners: Arc<Mutex<HashMap<IpAddr, ListenerHandle>>>,
    snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    /// Lazily built TLS interception state. The issuing
    /// intermediate appears only after the first URL-policy push, so
    /// eager construction at boot would pin `None` forever; each
    /// flow retries until it exists. `None` means interception is
    /// unavailable: flows that want it deny rather than splicing
    /// past their URL rules.
    tls: Arc<Mutex<HashMap<PathBuf, Arc<super::intercept::TlsInterception>>>>,
    state_dir: PathBuf,
    /// Privileged helper client: upstream dials and in-netns binds
    /// run in the daemon, which passes the finished sockets back.
    fd: super::fdpass::FdClient,
    enforcer: Arc<super::enforce::Enforcer>,
    upstreams: Arc<Vec<SocketAddr>>,
    flows: FlowTable,
    flow_ids: Arc<AtomicU64>,
}

struct ListenerHandle {
    shutdown: Arc<AtomicBool>,
    /// Runtime pid whose netns the listener is bound in. Pushes for the
    /// same pid reuse the listener (rebinding races the old accept
    /// thread's exit); a restart's new pid rebinds.
    pid: u32,
}

/// Live proxied flows per workspace, tracked so a push can close
/// what the new policy revokes. Entries hold cloned sockets: shutting
/// them wakes the relay loops immediately instead of waiting out
/// idle timeouts.
type FlowTable = Arc<Mutex<HashMap<IpAddr, HashMap<u64, TrackedFlow>>>>;

/// How a flow relays: blind bytes or inspected content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ProxyMode {
    Splice,
    Intercept,
}

impl ProxyMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Splice => "splice",
            Self::Intercept => "intercept",
        }
    }
}

struct TrackedFlow {
    client: TcpStream,
    upstream: TcpStream,
    mode: ProxyMode,
}

/// Unregisters its flow on drop, so the table cannot leak entries no
/// matter how the relay ends.
struct FlowGuard {
    table: FlowTable,
    workspace: IpAddr,
    id: u64,
}

impl FlowGuard {
    fn register(
        table: &FlowTable,
        ids: &AtomicU64,
        workspace: IpAddr,
        mode: ProxyMode,
        client: &TcpStream,
        upstream: &TcpStream,
    ) -> Option<Self> {
        let id = ids.fetch_add(1, Ordering::Relaxed);
        let flow = TrackedFlow {
            client: client.try_clone().ok()?,
            upstream: upstream.try_clone().ok()?,
            mode,
        };
        table
            .lock()
            .ok()?
            .entry(workspace)
            .or_default()
            .insert(id, flow);
        Some(Self {
            table: Arc::clone(table),
            workspace,
            id,
        })
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        if let Ok(mut table) = self.table.lock() {
            if let Some(flows) = table.get_mut(&self.workspace) {
                flows.remove(&self.id);
                if flows.is_empty() {
                    table.remove(&self.workspace);
                }
            }
        }
    }
}

impl Proxy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        policies: PolicyTable,
        records: mpsc::SyncSender<DecisionRecord>,
        stats: Arc<Mutex<ForwarderStats>>,
        observed: Arc<ObservedTable>,
        shutdown: Arc<AtomicBool>,
        snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
        state_dir: PathBuf,
        fd: super::fdpass::FdClient,
        enforcer: Arc<super::enforce::Enforcer>,
        upstreams: Arc<Vec<SocketAddr>>,
    ) -> Self {
        Self {
            policies,
            records,
            stats,
            observed,
            shutdown,
            counts: Arc::new(Mutex::new(HashMap::new())),
            listeners: Arc::new(Mutex::new(HashMap::new())),
            snapshots,
            tls: Arc::new(Mutex::new(HashMap::new())),
            state_dir,
            fd,
            enforcer,
            upstreams,
            flows: Arc::new(Mutex::new(HashMap::new())),
            flow_ids: Arc::new(AtomicU64::new(1)),
        }
    }

    fn shared(&self) -> Shared {
        Shared {
            policies: Arc::clone(&self.policies),
            records: self.records.clone(),
            stats: Arc::clone(&self.stats),
            observed: Arc::clone(&self.observed),
            shutdown: Arc::clone(&self.shutdown),
            counts: Arc::clone(&self.counts),
            snapshots: Arc::clone(&self.snapshots),
            tls: Arc::clone(&self.tls),
            state_dir: self.state_dir.clone(),
            fd: self.fd.clone(),
            enforcer: Arc::clone(&self.enforcer),
            upstreams: Arc::clone(&self.upstreams),
            flows: Arc::clone(&self.flows),
            flow_ids: Arc::clone(&self.flow_ids),
        }
    }

    /// Bind the workspace's in-netns listener after a push. Reuses the
    /// listener while the runtime pid is unchanged (rebinding races the
    /// old accept thread's exit); a restart's new pid rebinds, and a
    /// T1-only policy closes any leftover. A bind failure only logs:
    /// REDIRECTed SYNs then refuse at a closed port (fail closed), and
    /// DNS is unaffected.
    pub fn ensure_workspace(
        &self,
        workspace_ip: IpAddr,
        runtime_pid: Option<u32>,
        policy: &Arc<WorkspacePolicy>,
    ) {
        if policy.compiled.policy.enforcement < enclave_netpolicy::rule::EnforcementLevel::Sni {
            self.remove_workspace(workspace_ip);
            return;
        }
        // Flows close on every push, even when the listener below is
        // reused: the new policy is already installed, so anything it
        // revokes ends here.
        self.revoke_flows(workspace_ip);
        if let Some(pid) = runtime_pid {
            if let Ok(listeners) = self.listeners.lock() {
                if listeners
                    .get(&workspace_ip)
                    .is_some_and(|handle| handle.pid == pid)
                {
                    return;
                }
            }
        }
        // The old listener retires before any early return: a pid-less
        // push must still strand nothing. Live flows close with it: the
        // new policy is already installed, so anything it revokes ends
        // here and clients re-establish under the new document.
        self.remove_workspace(workspace_ip);
        let Some(pid) = runtime_pid else {
            eprintln!("netd: no runtime pid for {workspace_ip}; T3 refuses until a push names one");
            return;
        };
        match self.fd.bind_listener(workspace_ip, Duration::from_secs(10)) {
            Ok(listener) => {
                let handle = ListenerHandle {
                    shutdown: Arc::new(AtomicBool::new(false)),
                    pid,
                };
                let flag = Arc::clone(&handle.shutdown);
                if let Ok(mut listeners) = self.listeners.lock() {
                    listeners.insert(workspace_ip, handle);
                }
                let shared = self.shared();
                if std::thread::Builder::new()
                    .name(format!("netd-proxy-{workspace_ip}"))
                    .spawn(move || accept_loop(shared, listener, flag, workspace_ip))
                    .is_err()
                {
                    eprintln!("netd: failed to spawn proxy accept thread for {workspace_ip}");
                }
            }
            Err(error) => {
                eprintln!("netd: T3 listen in {workspace_ip}'s netns failed: {error}; proxied ports refuse");
            }
        }
    }

    /// Stop the workspace's listener, if any. In-flight connections drain
    /// on their own sockets.
    pub fn remove_workspace(&self, workspace_ip: IpAddr) {
        if let Ok(mut listeners) = self.listeners.lock() {
            if let Some(handle) = listeners.remove(&workspace_ip) {
                handle.shutdown.store(true, Ordering::Relaxed);
            }
        }
        self.revoke_flows(workspace_ip);
    }

    /// Close every live proxied flow for the workspace. Pushes call
    /// this after installing: flows the new policy revokes must not
    /// outlive it, and re-evaluating each flow's verdict would race
    /// the install, so all of them close and clients re-establish
    /// under the new document. A flow that dials between the install
    /// and this call registers after it and survives; the next push
    /// catches it.
    fn revoke_flows(&self, workspace_ip: IpAddr) {
        let closed = revoke_flows_in(&self.flows, workspace_ip);
        if closed > 0 {
            eprintln!("netd: closed {closed} revoked flows for {workspace_ip}");
        }
    }

    /// Live proxied connections per workspace and mode, counted from
    /// the flow table. The stats query fills `proxy_live` from this.
    pub fn live_snapshot(&self) -> Vec<super::control::ProxyLive> {
        match self.flows.lock() {
            Ok(table) => count_live(&table),
            Err(_) => Vec::new(),
        }
    }
}

/// Count live flows per workspace and mode, sorted for stable output.
fn count_live(
    table: &HashMap<IpAddr, HashMap<u64, TrackedFlow>>,
) -> Vec<super::control::ProxyLive> {
    let mut counts: HashMap<(IpAddr, ProxyMode), u64> = HashMap::new();
    for (workspace, flows) in table.iter() {
        for flow in flows.values() {
            *counts.entry((*workspace, flow.mode)).or_default() += 1;
        }
    }
    let mut live: Vec<super::control::ProxyLive> = counts
        .into_iter()
        .map(
            |((workspace, mode), connections)| super::control::ProxyLive {
                workspace,
                mode: mode.as_str().to_string(),
                connections,
            },
        )
        .collect();
    live.sort_by(|a, b| (a.workspace, &a.mode).cmp(&(b.workspace, &b.mode)));
    live
}

fn revoke_flows_in(table: &FlowTable, workspace_ip: IpAddr) -> usize {
    let drained = table
        .lock()
        .ok()
        .and_then(|mut table| table.remove(&workspace_ip))
        .unwrap_or_default();
    for flow in drained.values() {
        let _ = flow.client.shutdown(std::net::Shutdown::Both);
        let _ = flow.upstream.shutdown(std::net::Shutdown::Both);
    }
    drained.len()
}

/// Accept until the listener or the process shuts down. The listener
/// lives inside one workspace netns, so it names the workspace:
/// REDIRECTed peers carry the workspace IP, but direct dials arrive
/// from loopback and only the listener identifies them.
fn accept_loop(
    shared: Shared,
    listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    workspace: IpAddr,
) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) && !shared.shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let shared = shared.clone();
                if std::thread::Builder::new()
                    .name("netd-proxy-conn".to_string())
                    .spawn(move || shared.serve_conn(stream, peer, workspace))
                    .is_err()
                {
                    eprintln!("netd: failed to spawn proxy connection thread");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL);
            }
            Err(error) => {
                eprintln!("netd: proxy accept failed: {error}");
                std::thread::sleep(ACCEPT_POLL);
            }
        }
    }
}

#[derive(Clone)]
struct Shared {
    policies: PolicyTable,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    observed: Arc<ObservedTable>,
    shutdown: Arc<AtomicBool>,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    tls: Arc<Mutex<HashMap<PathBuf, Arc<super::intercept::TlsInterception>>>>,
    state_dir: PathBuf,
    fd: super::fdpass::FdClient,
    enforcer: Arc<super::enforce::Enforcer>,
    upstreams: Arc<Vec<SocketAddr>>,
    flows: FlowTable,
    flow_ids: Arc<AtomicU64>,
}

/// One connection's verdict: splice it, or answer the denial this way.
enum T3Verdict {
    Splice,
    Deny(DenyHow),
}

/// Whether a spliced TLS flow intercepts: go with the normalized SNI,
/// splice as before, or deny (attribution impossible or CA missing —
/// splicing would bypass the URL rules that want this host).
enum Intercept {
    Go(NormalizedName),
    Splice,
    Deny(Reason),
}

fn intercept_decision(
    tls: Option<&super::intercept::TlsInterception>,
    policy: &enclave_netpolicy::policy::Policy,
    hello: &peek::ClientHello,
) -> Intercept {
    let Some(raw) = hello.sni.as_deref() else {
        // No SNI: T3's no-SNI policy already decided; interception
        // cannot attribute what it cannot name.
        return Intercept::Splice;
    };
    if hello.has_ech {
        // The inner host hides behind encryption, so interception
        // could judge nothing anyway. Under outer-sni-only the
        // outer verdict already admitted this flow: splice per the
        // outer name rather than denying what the mode allows. Block
        // mode never reaches here (T3 denies ECH first).
        if policy.tls.ech == enclave_netpolicy::policy::EchMode::OuterSniOnly {
            return Intercept::Splice;
        }
        return Intercept::Deny(Reason::EchBlocked);
    }
    let Ok(sni) = normalize_name(raw) else {
        return Intercept::Splice;
    };
    if !super::intercept::TlsInterception::should_intercept(policy, &sni) {
        return Intercept::Splice;
    }
    match tls {
        Some(_) => Intercept::Go(sni),
        None => Intercept::Deny(Reason::EnforcerUnavailable),
    }
}

/// Drive one handshake to completion over a timeout'd socket.
trait HandshakeDrive {
    fn handshaking(&self) -> bool;
    fn pump_io(&mut self, sock: &mut TcpStream) -> std::io::Result<()>;
}

impl HandshakeDrive for rustls::ServerConnection {
    fn handshaking(&self) -> bool {
        self.is_handshaking()
    }

    fn pump_io(&mut self, sock: &mut TcpStream) -> std::io::Result<()> {
        self.complete_io(sock).map(|_| ())
    }
}

impl HandshakeDrive for rustls::ClientConnection {
    fn handshaking(&self) -> bool {
        self.is_handshaking()
    }

    fn pump_io(&mut self, sock: &mut TcpStream) -> std::io::Result<()> {
        self.complete_io(sock).map(|_| ())
    }
}

fn drive_handshake(conn: &mut dyn HandshakeDrive, sock: &mut TcpStream) -> std::io::Result<()> {
    while conn.handshaking() {
        conn.pump_io(sock)?;
    }
    Ok(())
}

/// Whether a handshake I/O error wraps a certificate rejection
/// (rustls preserves the typed error as the payload).
fn is_cert_failure(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|error| {
            matches!(
                error,
                rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented
            )
        })
}

enum DenyHow {
    /// Bare close (TLS default, unknown, malformed).
    Close,
    /// TLS fatal alert, then close.
    TlsAlert,
    /// HTTP 403 with the block page over this request line.
    Http403 { request: String },
    /// RST without a body (unknown-protocol deny: fail fast, say nothing).
    Reset,
}

/// The decided outcome with its log attribution.
struct T3Outcome {
    verdict: T3Verdict,
    record: RecordVerdict,
    reason: Reason,
    rule_id: Option<String>,
    layer: Option<Layer>,
    /// SNI/Host for the record, when one parsed.
    name: Option<String>,
    method: Option<String>,
}

impl Shared {
    /// Interception state, building it on first availability. The
    /// intermediate appears only after the first URL-policy push,
    /// so every flow retries until it exists; the native-roots load
    /// happens once per CA dir and later flows clone the cached
    /// handle. Leaf issuance reads the issuer files per call, so a
    /// re-signed intermediate takes effect without rebuilding this.
    fn interception(
        &self,
        policy: &WorkspacePolicy,
    ) -> Option<Arc<super::intercept::TlsInterception>> {
        let dir = policy
            .ca_dir
            .clone()
            .unwrap_or_else(|| self.state_dir.clone());
        let mut tls = self.tls.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(built) = tls.get(&dir) {
            return Some(Arc::clone(built));
        }
        match super::intercept::TlsInterception::new(&dir) {
            Ok(built) => {
                let built = Arc::new(built);
                tls.insert(dir, Arc::clone(&built));
                Some(built)
            }
            Err(error) => {
                eprintln!("netd: interception unavailable: {error:#}");
                None
            }
        }
    }

    fn policy_for(&self, peer: &IpAddr) -> Option<Arc<WorkspacePolicy>> {
        self.policies.lock().ok()?.get(peer).cloned()
    }

    fn bump(&self, apply: impl FnOnce(&mut ForwarderStats)) {
        if let Ok(mut stats) = self.stats.lock() {
            apply(&mut stats);
        }
    }

    /// Record one connection-setup latency (dial or TLS handshake leg)
    /// for the workspace and mode. Failures never reach here: only
    /// successful setups observe, so the histogram reads as setup
    /// cost rather than failure noise.
    fn observe_handshake(&self, workspace: IpAddr, mode: ProxyMode, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        let micros = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        self.bump(|stats| {
            let slot = match stats
                .proxy_handshakes
                .iter_mut()
                .find(|slot| slot.workspace == workspace && slot.mode == mode.as_str())
            {
                Some(slot) => slot,
                None => {
                    stats.proxy_handshakes.push(super::control::ProxyHandshake {
                        workspace,
                        mode: mode.as_str().to_string(),
                        count: 0,
                        sum_micros: 0,
                        buckets: [0; super::control::HANDSHAKE_BUCKETS.len()],
                    });
                    stats.proxy_handshakes.last_mut().expect("just pushed")
                }
            };
            slot.observe(secs, micros);
        });
    }

    fn emit(&self, record: DecisionRecord) {
        if self.records.try_send(record).is_err() {
            self.bump(|stats| stats.records_dropped += 1);
        }
    }

    fn serve_conn(&self, client: TcpStream, peer: SocketAddr, workspace: IpAddr) {
        let Some(policy) = self.policy_for(&workspace) else {
            eprintln!("netd: proxy connection from {workspace} with no policy; closing");
            return;
        };
        let _guard = match ConnGuard::acquire(&self.counts, &self.stats, workspace) {
            Some(guard) => guard,
            None => {
                self.emit(self.record(
                    &policy,
                    RecordVerdict::Deny,
                    Reason::Capacity,
                    None,
                    None,
                    None,
                    None,
                    None,
                    peer.ip(),
                ));
                return;
            }
        };
        // Provenance picks the mode: REDIRECTed traffic's pre-NAT
        // destination differs from the local address (transparent);
        // direct dials report the listener itself (explicit, when the
        // policy enables it, refused before the peek so a disabled
        // mode fails fast).
        let original = original_dst(&client).filter(|orig| Some(*orig) != client.local_addr().ok());
        if original.is_none() && !policy.compiled.policy.tls.explicit_proxy {
            eprintln!(
                "netd: direct proxy connection from {workspace} with explicit mode off; closing"
            );
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::Default,
                Some("default".to_string()),
                None,
                None,
                None,
                None,
                peer.ip(),
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            return;
        }
        let (peeked, prefix) = match peek_client(&client, peer) {
            Ok(found) => found,
            Err(prefix) => {
                // Handshake deadline: enforce refuses (nothing to decide
                // on); observe-only modes splice blind, flushing whatever
                // the peek consumed first. Direct dials have nowhere to
                // splice to, so they refuse in every mode.
                let Some(dst) = original else {
                    self.emit(self.record(
                        &policy,
                        RecordVerdict::Deny,
                        Reason::Capacity,
                        None,
                        None,
                        None,
                        None,
                        None,
                        peer.ip(),
                    ));
                    self.bump(|stats| stats.proxy_denied += 1);
                    return;
                };
                if policy.compiled.policy.mode == Mode::Enforce {
                    self.emit(self.record(
                        &policy,
                        RecordVerdict::Deny,
                        Reason::Capacity,
                        None,
                        None,
                        None,
                        None,
                        Some(dst),
                        peer.ip(),
                    ));
                    self.bump(|stats| stats.proxy_denied += 1);
                    return;
                }
                self.emit(self.record(
                    &policy,
                    RecordVerdict::WouldDeny,
                    Reason::Capacity,
                    None,
                    None,
                    None,
                    None,
                    Some(dst),
                    peer.ip(),
                ));
                self.splice_uninspected(client, &policy, workspace, dst, peer, prefix);
                return;
            }
        };
        match original {
            Some(dst) => {
                self.serve_transparent(client, policy, peer, workspace, dst, peeked, prefix);
            }
            None => self.serve_explicit(client, policy, peer, workspace, peeked, prefix),
        }
    }

    /// One REDIRECTed connection: decide by SNI/Host against the
    /// workspace policy, then splice upstream or answer the denial.
    #[allow(clippy::too_many_arguments)]
    fn serve_transparent(
        &self,
        client: TcpStream,
        policy: Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        original: SocketAddr,
        peeked: Peeked,
        prefix: Vec<u8>,
    ) {
        let mut outcome = decide_connection(
            &policy.compiled.policy,
            policy.host_local_allowed,
            &peeked,
            &original,
            &*self.snapshots,
        );
        // SNI/IP consistency (opt-in): a named allow whose destination
        // the resolver never observed for this name is spoofed. The
        // lookup re-normalizes from the peek (the record keeps the raw
        // form); an unnormalizable name fails closed as unobserved.
        // Mismatch denies (or logs) per action; soft modes splice with
        // `would_deny` instead of refusing.
        let observed_name = match &peeked {
            Peeked::Tls(hello) => hello
                .sni
                .as_deref()
                .and_then(|sni| normalize_name(sni).ok()),
            Peeked::Http(request) => request
                .host
                .as_deref()
                .and_then(host_name)
                .and_then(|bare| normalize_name(&bare).ok()),
            _ => None,
        };
        let unobserved = match observed_name {
            Some(name) => !self
                .observed
                .contains(workspace, name.as_str(), original.ip()),
            None => true,
        };
        if matches!(outcome.verdict, T3Verdict::Splice)
            && matches!(outcome.record, RecordVerdict::Allow)
            && outcome.name.is_some()
            && policy.compiled.policy.tls.verify_sni_ip
            && unobserved
        {
            let action = policy
                .compiled
                .policy
                .tls
                .resolve_mismatch(policy.compiled.policy.effective_default());
            let soft = policy.compiled.policy.mode != Mode::Enforce;
            if action == enclave_netpolicy::policy::MismatchAction::Deny && !soft {
                outcome.verdict = T3Verdict::Deny(match &peeked {
                    Peeked::Tls(_) => DenyHow::for_tls(&policy.compiled.policy),
                    Peeked::Http(request) => DenyHow::for_http(
                        &policy.compiled.policy,
                        &request.method,
                        request.host.as_deref().unwrap_or_default(),
                        &request.target,
                    ),
                    _ => DenyHow::Close,
                });
                outcome.record = RecordVerdict::Deny;
                outcome.reason = Reason::SniIpMismatch;
            } else if action == enclave_netpolicy::policy::MismatchAction::Deny {
                outcome.record = RecordVerdict::WouldDeny;
                outcome.reason = Reason::SniIpMismatch;
            } else {
                outcome.reason = Reason::SniIpMismatch;
            }
        }
        let T3Outcome {
            verdict,
            record,
            reason,
            rule_id,
            layer,
            name,
            method,
        } = outcome;
        self.emit(self.record(
            &policy,
            record,
            reason,
            rule_id.clone(),
            layer,
            name,
            method,
            Some(original),
            peer.ip(),
        ));
        match verdict {
            T3Verdict::Splice => {
                self.bump(|stats| stats.proxied += 1);
                // Url enforcement filters request by request (T4):
                // plaintext directly, TLS through interception.
                if policy.compiled.policy.enforcement >= EnforcementLevel::Url {
                    if let Peeked::Http(request) = &peeked {
                        if !request.method.eq_ignore_ascii_case("connect") {
                            self.filter_http(client, &policy, peer, workspace, original, prefix);
                            return;
                        }
                    }
                    if let Peeked::Tls(hello) = &peeked {
                        let name_or_ip = hello
                            .sni
                            .clone()
                            .unwrap_or_else(|| original.ip().to_string());
                        match intercept_decision(
                            self.interception(policy.as_ref()).as_deref(),
                            &policy.compiled.policy,
                            hello,
                        ) {
                            Intercept::Go(name) => {
                                self.intercept_tls(
                                    client, &policy, peer, workspace, original, &name, prefix,
                                );
                                return;
                            }
                            Intercept::Deny(reason)
                                if policy.compiled.policy.mode != Mode::Enforce =>
                            {
                                // Soft modes observe: record what would
                                // happen, then splice like T3 did.
                                self.emit(self.record(
                                    &policy,
                                    RecordVerdict::WouldDeny,
                                    reason,
                                    None,
                                    None,
                                    Some(name_or_ip),
                                    None,
                                    Some(original),
                                    peer.ip(),
                                ));
                            }
                            Intercept::Deny(reason) => {
                                self.emit(self.record(
                                    &policy,
                                    RecordVerdict::Deny,
                                    reason,
                                    None,
                                    None,
                                    Some(name_or_ip),
                                    None,
                                    Some(original),
                                    peer.ip(),
                                ));
                                self.bump(|stats| stats.proxy_denied += 1);
                                answer_deny(
                                    client,
                                    DenyHow::for_tls(&policy.compiled.policy),
                                    &policy,
                                    None,
                                    None,
                                );
                                return;
                            }
                            Intercept::Splice => {}
                        }
                    }
                }
                self.splice(client, &policy, workspace, original, peer, prefix);
            }
            T3Verdict::Deny(how) => {
                self.bump(|stats| stats.proxy_denied += 1);
                answer_deny(client, how, &policy, rule_id.as_deref(), layer);
            }
        }
    }

    /// One direct-dialed connection (explicit mode): the request names
    /// its own destination (CONNECT authority, absolute-form URL, or
    /// origin-form Host). Names resolve through the enforcer
    /// in-process under the workspace's identity, so the real T2
    /// decides, collapses, and grants before the dial; the dial
    /// itself still faces T1. Denials answer 403 (policy) or 400
    /// (malformed);
    /// unreachable upstreams answer 502.
    fn serve_explicit(
        &self,
        client: TcpStream,
        policy: Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        peeked: Peeked,
        prefix: Vec<u8>,
    ) {
        let Peeked::Http(request) = &peeked else {
            // Direct TLS or unparseable bytes name no destination, in
            // every mode: refuse.
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::UnknownProtocol,
                None,
                None,
                None,
                None,
                None,
                workspace,
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            return;
        };
        let soft = policy.compiled.policy.mode != Mode::Enforce;
        let Some(target) =
            parse_explicit_target(&request.method, &request.target, request.host.as_deref())
        else {
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::UnknownProtocol,
                None,
                None,
                None,
                Some(request.method.clone()),
                None,
                workspace,
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            answer_bad_request(client, "Bad explicit proxy request\n");
            return;
        };
        // IP literals skip resolution; the dial faces T1 directly.
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            let dst = SocketAddr::new(ip, target.port);
            let cover = cidr_allows(&policy.compiled.policy, ip);
            let covered = cover.is_some() || policy.compiled.policy.tls.allow_no_sni;
            if !covered {
                self.emit(self.record(
                    &policy,
                    if soft {
                        RecordVerdict::WouldDeny
                    } else {
                        RecordVerdict::Deny
                    },
                    Reason::NoSni,
                    None,
                    None,
                    None,
                    Some(request.method.clone()),
                    Some(dst),
                    workspace,
                ));
                // Soft or not, a denied explicit target refuses: the
                // WouldDeny record above already observes the verdict,
                // and originating an upstream connection the policy
                // denies would create connectivity instead of watching
                // it. Only transparent splices preserve fate in soft
                // modes.
                self.bump(|stats| stats.proxy_denied += 1);
                answer_deny(
                    client,
                    explicit_deny_how(
                        &policy.compiled.policy,
                        &request.method,
                        &target.host,
                        &request.target,
                    ),
                    &policy,
                    None,
                    None,
                );
                return;
            }
            let (rule_id, layer) = cover.map_or((None, None), |(id, layer)| (Some(id), layer));
            self.emit(self.record(
                &policy,
                RecordVerdict::Allow,
                if rule_id.is_some() {
                    Reason::Rule
                } else {
                    Reason::NoSni
                },
                rule_id,
                layer,
                None,
                Some(request.method.clone()),
                Some(dst),
                workspace,
            ));
            self.bump(|stats| stats.proxied += 1);
            self.splice_explicit(
                client,
                &policy,
                peer,
                workspace,
                vec![dst],
                target.connect,
                prefix,
            );
            return;
        }
        let name = match normalize_name(&target.host) {
            Ok(name) => name,
            Err(_) => {
                self.emit(self.record(
                    &policy,
                    RecordVerdict::Deny,
                    Reason::UnknownProtocol,
                    None,
                    None,
                    None,
                    Some(request.method.clone()),
                    None,
                    workspace,
                ));
                self.bump(|stats| stats.proxy_denied += 1);
                answer_bad_request(client, "Bad explicit proxy request\n");
                return;
            }
        };
        // The name gate pre-checks quickly with correct attribution;
        // the stub resolution below is authoritative (T2 may still
        // refuse via collapse, CNAME scan, or rebinding).
        let admitted = name_admitted(&policy.compiled.policy, &name, &*self.snapshots);
        if admitted.is_none() {
            let outcome = named_outcome(
                soft,
                Decision {
                    verdict: Verdict::Deny,
                    reason: Reason::Default,
                    tier: Tier::T3,
                    path: Vec::new(),
                    terminal: Terminal {
                        rule_id: "default".to_string(),
                        layer: None,
                    },
                    notes: Vec::new(),
                    normalized: NormalizedView {
                        host: Some(name.as_str().to_string()),
                        path: None,
                    },
                },
                Some(target.host.clone()),
                Some(request.method.clone()),
                explicit_deny_how(
                    &policy.compiled.policy,
                    &request.method,
                    &target.host,
                    &request.target,
                ),
            );
            self.emit(self.record(
                &policy,
                outcome.record,
                outcome.reason,
                outcome.rule_id.clone(),
                outcome.layer,
                outcome.name,
                outcome.method,
                None,
                workspace,
            ));
            match outcome.verdict {
                T3Verdict::Splice => {
                    // The gate denied but soft mode splices: still
                    // refuse rather than originating an upstream
                    // connection the policy denies (see above).
                    self.bump(|stats| stats.proxy_denied += 1);
                    answer_deny(
                        client,
                        explicit_deny_how(
                            &policy.compiled.policy,
                            &request.method,
                            &target.host,
                            &request.target,
                        ),
                        &policy,
                        Some("default"),
                        None,
                    );
                }
                T3Verdict::Deny(how) => {
                    self.bump(|stats| stats.proxy_denied += 1);
                    answer_deny(
                        client,
                        how,
                        &policy,
                        outcome.rule_id.as_deref(),
                        outcome.layer,
                    );
                }
            }
            return;
        }
        let (rule_id, layer) = admitted.expect("name admitted above");
        let reason = if rule_id == "default" {
            Reason::Default
        } else if rule_id.starts_with("list:") {
            Reason::List
        } else {
            Reason::Rule
        };
        let addrs = self.stub_resolve(&policy, workspace, &name, target.port);
        if addrs.is_empty() {
            // T2 refused (collapse, CNAME deny, rebinding): its own
            // record carries the true reason; here, fall through.
            self.emit(self.record(
                &policy,
                RecordVerdict::Deny,
                Reason::Default,
                Some("default".to_string()),
                None,
                Some(target.host.clone()),
                Some(request.method.clone()),
                None,
                workspace,
            ));
            self.bump(|stats| stats.proxy_denied += 1);
            answer_deny(
                client,
                explicit_deny_how(
                    &policy.compiled.policy,
                    &request.method,
                    &target.host,
                    &request.target,
                ),
                &policy,
                Some("default"),
                None,
            );
            return;
        }
        self.emit(self.record(
            &policy,
            RecordVerdict::Allow,
            reason,
            Some(rule_id),
            layer,
            Some(target.host.clone()),
            Some(request.method.clone()),
            Some(addrs[0]),
            workspace,
        ));
        self.bump(|stats| stats.proxied += 1);
        self.splice_explicit(
            client,
            &policy,
            peer,
            workspace,
            addrs,
            target.connect,
            prefix,
        );
    }

    /// Resolve `name` as the workspace, returning dialable addresses.
    /// The query runs through the enforcer in-process with the
    /// workspace's identity: T2 decides, collapses, inserts, and logs
    /// it exactly as if the workload had asked, with no namespace
    /// join and no UDP round trip. Empty on any failure.
    fn stub_resolve(
        &self,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        name: &NormalizedName,
        port: u16,
    ) -> Vec<SocketAddr> {
        let mut addrs = self.stub_query(policy, workspace, name, super::dns_wire::RTYPE_A);
        if policy.ipv6_egress {
            addrs.extend(self.stub_query(policy, workspace, name, super::dns_wire::RTYPE_AAAA));
        }
        // A sinkhole answer means T2 denied: refuse without dialing
        // the operator's sinkhole.
        let sinkholed = !addrs.is_empty()
            && policy
                .compiled
                .policy
                .dns
                .sinkhole_address
                .is_some_and(|sink| addrs.iter().all(|addr| addr.ip() == sink));
        if sinkholed {
            return Vec::new();
        }
        for addr in &mut addrs {
            addr.set_port(port);
        }
        addrs
    }

    /// One synthetic query through the enforcer in-process, returning
    /// dialable addresses for `rtype`. Empty on any failure.
    fn stub_query(
        &self,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        name: &NormalizedName,
        rtype: u16,
    ) -> Vec<SocketAddr> {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u16;
        let query = match rtype {
            super::dns_wire::RTYPE_AAAA => super::dns_wire::build_aaaa_query(name.as_str(), id),
            _ => super::dns_wire::build_a_query(name.as_str(), id),
        };
        let query = match query {
            Some(query) => query,
            None => return Vec::new(),
        };
        // Port zero: cache, collapse, and observation keys use the IP
        // only, so the synthetic peer attributes exactly like the real
        // workload query would.
        let peer = SocketAddr::new(workspace, 0);
        let response =
            match self
                .enforcer
                .handle(&query, peer, Protocol::Udp, &self.upstreams, policy)
            {
                Some(response) => response,
                None => return Vec::new(),
            };
        super::dns_wire::parse_stub_response_addrs(&response, id)
            .into_iter()
            .map(|addr| SocketAddr::new(addr, 0))
            .collect()
    }

    /// Dial the first reachable candidate and splice. CONNECT consumes
    /// its head (the tunnel starts after `200`); plain requests flow
    /// whole, prefix first. All candidates failing answers 502.
    #[allow(clippy::too_many_arguments)]
    fn splice_explicit(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        addrs: Vec<SocketAddr>,
        connect: bool,
        prefix: Vec<u8>,
    ) {
        for dst in &addrs {
            let dial_started = Instant::now();
            match self.fd.dial(workspace, *dst, EXPLICIT_DIAL_TIMEOUT) {
                Ok(upstream) => {
                    self.observe_handshake(workspace, ProxyMode::Splice, dial_started.elapsed());
                    let _flow = FlowGuard::register(
                        &self.flows,
                        &self.flow_ids,
                        workspace,
                        ProxyMode::Splice,
                        &client,
                        &upstream,
                    );
                    let idle = policy.compiled.policy.tls.resolve_idle_timeout();
                    if connect {
                        let mut client = client;
                        if client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .is_err()
                        {
                            return;
                        }
                        // Bytes pipelined with the head belong to the
                        // tunnel; the peek guarantees the terminator.
                        let tail = head_end(&prefix).map_or(&[][..], |end| &prefix[end..]);
                        splice(client, upstream, &self.shutdown, tail, idle);
                    } else {
                        splice(client, upstream, &self.shutdown, &prefix, idle);
                    }
                    return;
                }
                Err(_) => continue,
            }
        }
        eprintln!("netd: explicit dial to {peer} failed for all candidates");
        self.bump(|stats| stats.upstream_errors += 1);
        answer_bad_gateway(client);
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        policy: &Arc<WorkspacePolicy>,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: Option<String>,
        layer: Option<Layer>,
        name: Option<String>,
        method: Option<String>,
        original: Option<SocketAddr>,
        client: IpAddr,
    ) -> DecisionRecord {
        DecisionRecord {
            seq: None,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            project: None,
            sandbox: None,
            workspace: if policy.workspace_name.is_empty() {
                None
            } else {
                Some(policy.workspace_name.clone())
            },
            tier: Tier::T3,
            verdict,
            mode: policy.compiled.policy.mode,
            reason,
            rule_id,
            layer,
            list: None,
            protocol: Some(Protocol::Tcp),
            dst_ip: original.map(|addr| addr.ip()),
            dst_port: original.map(|addr| addr.port()),
            name,
            qtype: None,
            answers: Vec::new(),
            client_ip: Some(client),
            upstream_ms: None,
            url: None,
            method,
            bytes_out: None,
            bytes_in: None,
            duration_ms: None,
            policy_generation: Some(policy.generation),
            operation_id: None,
        }
    }

    /// One T3-admitted plaintext connection at Url enforcement: filter
    /// every request head by URL and method (T4), relaying allowed
    /// exchanges framed so keep-alive pairs correctly. Each request is
    /// judged on its own Host — a keep-alive host-switch cannot smuggle
    /// past the first request's verdict. Denials answer 403 and close;
    /// soft modes forward with `would_deny` records instead.
    #[allow(clippy::too_many_arguments)]
    fn filter_http(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        original: SocketAddr,
        prefix: Vec<u8>,
    ) {
        let dial_started = Instant::now();
        let upstream = match self.fd.dial(workspace, original, CONNECT_TIMEOUT) {
            Ok(upstream) => upstream,
            Err(error) => {
                eprintln!("netd: filter dial to {original} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
                return;
            }
        };
        self.observe_handshake(workspace, ProxyMode::Intercept, dial_started.elapsed());
        let idle = policy.compiled.policy.tls.resolve_idle_timeout();
        let _flow = FlowGuard::register(
            &self.flows,
            &self.flow_ids,
            workspace,
            ProxyMode::Intercept,
            &client,
            &upstream,
        );
        let pump = FilterPump::new(Box::new(client), Box::new(upstream), prefix, idle);
        self.filter_loop(pump, policy, peer, original, RequestScheme::Http);
    }

    /// The per-request judge shared by plaintext and intercepted legs:
    /// build each request's URL, decide at T4, relay or deny. The only
    /// leg difference is the URL scheme (what the transport proved).
    #[allow(clippy::too_many_arguments)]
    fn filter_loop(
        &self,
        mut pump: FilterPump,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        original: SocketAddr,
        scheme: RequestScheme,
    ) {
        for _ in 0..MAX_FILTERED_REQUESTS {
            match pump.next_request() {
                Ok(None) => return,
                Err(error) => {
                    eprintln!("netd: filter read for {peer} failed: {error}");
                    self.emit(self.record(
                        policy,
                        RecordVerdict::Deny,
                        Reason::UnknownProtocol,
                        None,
                        None,
                        None,
                        None,
                        Some(original),
                        peer.ip(),
                    ));
                    self.bump(|stats| stats.proxy_denied += 1);
                    return;
                }
                Ok(Some((head, head_bytes))) => {
                    if head.method.eq_ignore_ascii_case("connect") {
                        // CONNECT names no URL and transparent mode has
                        // nothing to tunnel to: never splice. Plaintext
                        // legs get a final 502 like explicit CONNECT
                        // failures; TLS legs cannot carry plaintext, so
                        // they close.
                        self.emit(self.record(
                            policy,
                            RecordVerdict::Deny,
                            Reason::UnknownProtocol,
                            None,
                            None,
                            None,
                            Some(head.method),
                            Some(original),
                            peer.ip(),
                        ));
                        self.bump(|stats| stats.proxy_denied += 1);
                        if scheme == RequestScheme::Http {
                            let body = "cannot tunnel CONNECT on transparent paths\n";
                            let _ = write!(
                                pump.client,
                                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = pump.client.shutdown_both();
                        }
                        return;
                    }
                    let Some((name, url, url_logged)) =
                        self.filter_url(&mut pump, policy, &head, &original, peer, scheme)
                    else {
                        return;
                    };
                    // URL-scoped T4: when URL rules cover the request
                    // host, the request judges against the URL
                    // projection, not the full policy, so a
                    // connection-level CIDR, domain, or list leg cannot
                    // grant a path its URL rules do not cover.
                    // Uncovered hosts and hostless requests keep the
                    // full policy (judged by destination IP).
                    let scope = match (&policy.url_scoped, &name) {
                        (Some(scoped), Some(name))
                            if scoped.layers.values().any(|layer| {
                                layer.rules.iter().any(|rule| {
                                    rule.urls.iter().any(|pattern| pattern.host.matches(name))
                                })
                            }) =>
                        {
                            scoped
                        }
                        _ => &policy.compiled.policy,
                    };
                    let decision = decide(
                        scope,
                        &RequestCtx {
                            tier: Tier::T4,
                            protocol: Some(Protocol::Tcp),
                            dst_ip: Some(original.ip()),
                            dst_port: Some(original.port()),
                            name: name.clone(),
                            url: Some(url),
                            method: Some(head.method.to_ascii_uppercase()),
                            host_local_allowed: policy.host_local_allowed,
                        },
                        &*self.snapshots,
                    );
                    let soft = policy.compiled.policy.mode != Mode::Enforce;
                    if decision.verdict == Verdict::Deny && !soft {
                        self.emit(self.record_t4(
                            policy,
                            RecordVerdict::Deny,
                            decision.reason,
                            Some(decision.terminal.rule_id.clone()),
                            decision.terminal.layer,
                            name.as_ref().map(|name| name.as_str().to_string()),
                            Some(head.method.clone()),
                            Some(original),
                            peer.ip(),
                            url_logged,
                        ));
                        self.bump(|stats| stats.proxy_denied += 1);
                        self.bump(|stats| stats.http_denied += 1);
                        match DenyHow::for_http(
                            &policy.compiled.policy,
                            &head.method,
                            head.host.as_deref().unwrap_or_default(),
                            &head.target,
                        ) {
                            DenyHow::Http403 { request } => {
                                let page = render_http403(
                                    &policy.compiled.policy,
                                    Some(&decision.terminal.rule_id),
                                    decision.terminal.layer,
                                    &policy.workspace_name,
                                    &request,
                                );
                                pump.answer(&page);
                            }
                            DenyHow::Reset => {
                                pump.reset();
                            }
                            _ => {
                                pump.answer(&[]);
                            }
                        }
                        return;
                    }
                    // Hard denies returned above, so a deny here is a
                    // soft-mode `would_deny` with the bytes forwarded.
                    let recorded = if decision.verdict == Verdict::Deny {
                        RecordVerdict::WouldDeny
                    } else {
                        RecordVerdict::Allow
                    };
                    self.emit(self.record_t4(
                        policy,
                        recorded,
                        decision.reason,
                        Some(decision.terminal.rule_id.clone()),
                        decision.terminal.layer,
                        name.as_ref().map(|name| name.as_str().to_string()),
                        Some(head.method.clone()),
                        Some(original),
                        peer.ip(),
                        url_logged,
                    ));
                    self.bump(|stats| stats.http_requests += 1);
                    match pump.relay_exchange(&head, &head_bytes) {
                        Ok(ExchangeEnd::Again) => {}
                        Ok(ExchangeEnd::Close) => return,
                        Ok(ExchangeEnd::Splice) => {
                            pump.into_opaque(&self.shutdown);
                            return;
                        }
                        Err(_) => return,
                    }
                }
            }
        }
    }

    /// Build the decision URL for one filtered request: absolute-form
    /// targets parse directly (and must agree with Host when both are
    /// present); origin-form needs the Host header, else the URL names
    /// the destination IP literally. The scheme is the leg's (what the
    /// transport proved); a crossed absolute-form claims a transport
    /// that did not happen. Returns the decision name (None for IP
    /// URLs), the URL, and the query-stripped URL for records.
    /// Malformed or smuggling-shaped requests answer 400 and None.
    fn filter_url(
        &self,
        pump: &mut FilterPump,
        policy: &Arc<WorkspacePolicy>,
        head: &peek::HttpHead,
        original: &SocketAddr,
        peer: SocketAddr,
        scheme: RequestScheme,
    ) -> Option<(Option<NormalizedName>, RequestUrl, Option<String>)> {
        // Malformed or smuggling-shaped requests answer 400: the
        // framing parsed, but no URL can be judged from it.
        macro_rules! bad {
            () => {{
                self.emit(self.record(
                    policy,
                    RecordVerdict::Deny,
                    Reason::UnknownProtocol,
                    None,
                    None,
                    None,
                    Some(head.method.clone()),
                    Some(*original),
                    peer.ip(),
                ));
                self.bump(|stats| stats.proxy_denied += 1);
                pump.answer(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return None;
            }};
        }
        let scheme_text = match scheme {
            RequestScheme::Http => "http",
            RequestScheme::Https => "https",
        };
        let url = if head.target.contains("://") {
            let Ok(parsed) = RequestUrl::parse(&head.target) else {
                bad!();
            };
            if parsed.scheme != scheme {
                bad!();
            }
            if let Some(host) = head.host.as_deref() {
                let bare = host
                    .strip_prefix('[')
                    .and_then(|rest| rest.split(']').next())
                    .unwrap_or_else(|| host.rsplit(':').next().unwrap_or(host));
                let matches = match &parsed.host {
                    HostRef::Name(name) => bare.eq_ignore_ascii_case(name.as_str()),
                    HostRef::Ip(ip) => bare.parse::<IpAddr>().is_ok_and(|held| held == *ip),
                };
                // Host/authority mismatch is smuggling: which name
                // would the decision even judge?
                if !matches {
                    bad!();
                }
            }
            parsed
        } else {
            if !head.target.starts_with('/') {
                bad!();
            }
            match head.host.as_deref() {
                Some(host) => {
                    let Ok(parsed) =
                        RequestUrl::parse(&format!("{scheme_text}://{host}{}", head.target))
                    else {
                        bad!();
                    };
                    parsed
                }
                None => {
                    // HTTP/1.0 without Host: judge the destination IP,
                    // never a name the bytes did not carry.
                    let authority = match original.ip() {
                        IpAddr::V4(ip) => ip.to_string(),
                        IpAddr::V6(ip) => format!("[{ip}]"),
                    };
                    let Ok(parsed) = RequestUrl::parse(&format!(
                        "{scheme_text}://{authority}:{}{}",
                        original.port(),
                        head.target
                    )) else {
                        bad!();
                    };
                    parsed
                }
            }
        };
        let name = match &url.host {
            HostRef::Name(name) => Some(name.clone()),
            HostRef::Ip(_) => None,
        };
        // Records carry the URL without its query string: paths decide
        // policy, queries carry user data.
        let default_port = match scheme {
            RequestScheme::Http => 80,
            RequestScheme::Https => 443,
        };
        let authority = match &url.host {
            HostRef::Name(name) => {
                if url.port == default_port {
                    name.as_str().to_string()
                } else {
                    format!("{}:{}", name.as_str(), url.port)
                }
            }
            HostRef::Ip(ip) => format!("{ip}:{}", url.port),
        };
        let logged = format!("{scheme_text}://{authority}{}", url.path_string());
        Some((name, url, Some(logged)))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_t4(
        &self,
        policy: &Arc<WorkspacePolicy>,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: Option<String>,
        layer: Option<Layer>,
        name: Option<String>,
        method: Option<String>,
        original: Option<SocketAddr>,
        client: IpAddr,
        url: Option<String>,
    ) -> DecisionRecord {
        let mut record = self.record(
            policy, verdict, reason, rule_id, layer, name, method, original, client,
        );
        record.tier = Tier::T4;
        record.url = url;
        record
    }

    /// Terminate the client's handshake with a leaf for `sni`,
    /// originate a verified upstream leg to the original destination,
    /// and filter the decrypted HTTP per request (T4). Upstream dials
    /// and handshakes run before the client handshake completes, so
    /// failures deny before anything was promised. Any leg failure
    /// denies loudly; nothing here ever splices past URL rules.
    #[allow(clippy::too_many_arguments)]
    fn intercept_tls(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        peer: SocketAddr,
        workspace: IpAddr,
        original: SocketAddr,
        sni: &NormalizedName,
        prefix: Vec<u8>,
    ) {
        let owned = self.interception(policy);
        let tls = match owned.as_deref() {
            Some(tls) => tls,
            None => {
                // Unreachable: the decision denies without an issuer.
                // Loud anyway, in case a caller ever skips the decision.
                eprintln!("netd: interception unavailable for {peer}: no issuer");
                return;
            }
        };
        let idle = policy.compiled.policy.tls.resolve_idle_timeout();
        let deny = |proxy: &Self, reason: Reason| {
            proxy.emit(proxy.record(
                policy,
                RecordVerdict::Deny,
                reason,
                None,
                None,
                Some(sni.as_str().to_string()),
                None,
                Some(original),
                peer.ip(),
            ));
            proxy.bump(|stats| stats.proxy_denied += 1);
        };
        // Leaf first: no leaf, no MITM, deny before touching the wire.
        let (chain, key) = match tls.leaf_for(sni.as_str()) {
            Ok(leaf) => leaf,
            Err(error) => {
                eprintln!("netd: leaf issuance for {peer} failed: {error:#}");
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        // Upstream leg before the client leg: dial, then verify.
        let mut upstream = match self.fd.dial(workspace, original, CONNECT_TIMEOUT) {
            Ok(upstream) => upstream,
            Err(error) => {
                eprintln!("netd: intercept dial to {original} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
                return;
            }
        };
        let _ = upstream.set_read_timeout(Some(idle));
        let server_name = match rustls::pki_types::ServerName::try_from(sni.as_str().to_string()) {
            Ok(name) => name,
            Err(_) => {
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        let mut upstream_conn =
            match rustls::ClientConnection::new(Arc::clone(tls.client_config()), server_name) {
                Ok(conn) => conn,
                Err(error) => {
                    eprintln!("netd: upstream config for {peer} failed: {error:?}");
                    deny(self, Reason::UnknownProtocol);
                    return;
                }
            };
        let upstream_handshake_started = Instant::now();
        if let Err(error) = drive_handshake(&mut upstream_conn, &mut upstream) {
            if is_cert_failure(&error) {
                eprintln!("netd: upstream certificate rejected for {peer}: {error}");
                deny(self, Reason::UpstreamCertInvalid);
            } else {
                eprintln!("netd: upstream handshake to {original} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
            }
            return;
        }
        self.observe_handshake(
            workspace,
            ProxyMode::Intercept,
            upstream_handshake_started.elapsed(),
        );
        // Client leg, with the peeked flight fed first.
        let server_config = match tls.server_config(chain, key) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("netd: server config for {peer} failed: {error:#}");
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        let mut client_conn = match rustls::ServerConnection::new(Arc::new(server_config)) {
            Ok(conn) => conn,
            Err(error) => {
                eprintln!("netd: server session for {peer} failed: {error:?}");
                deny(self, Reason::UnknownProtocol);
                return;
            }
        };
        let mut client = client;
        let _ = client.set_read_timeout(Some(idle));
        if let Err(error) = client_conn.read_tls(&mut &prefix[..]) {
            eprintln!("netd: client flight for {peer} failed: {error}");
            deny(self, Reason::UnknownProtocol);
            return;
        }
        // Process the peeked flight before the first socket read:
        // complete_io reads first, so without this the drive blocks
        // waiting for bytes the client already sent while the client
        // waits for our flight back (both sides time out instead of
        // handshaking). A process failure means the peek and rustls
        // disagree about the flight: deny, never splice.
        if let Err(error) = client_conn.process_new_packets() {
            eprintln!("netd: client flight for {peer} rejected: {error:?}");
            deny(self, Reason::UnknownProtocol);
            return;
        }
        let client_handshake_started = Instant::now();
        if let Err(error) = drive_handshake(&mut client_conn, &mut client) {
            eprintln!("netd: client handshake for {peer} failed: {error}");
            deny(self, Reason::UnknownProtocol);
            return;
        }
        self.observe_handshake(
            workspace,
            ProxyMode::Intercept,
            client_handshake_started.elapsed(),
        );
        let _flow = FlowGuard::register(
            &self.flows,
            &self.flow_ids,
            workspace,
            ProxyMode::Intercept,
            &client,
            &upstream,
        );
        let pump = FilterPump::new(
            Box::new(TlsServerStream {
                inner: rustls::StreamOwned::new(client_conn, client),
            }),
            Box::new(TlsClientStream {
                inner: rustls::StreamOwned::new(upstream_conn, upstream),
            }),
            Vec::new(),
            idle,
        );
        self.filter_loop(pump, policy, peer, original, RequestScheme::Https);
    }

    /// Splice after the peek gave up (observe-only modes): the bytes flow
    /// untouched and unjudged.
    fn splice_uninspected(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        dst: SocketAddr,
        peer: SocketAddr,
        prefix: Vec<u8>,
    ) {
        let dial_started = Instant::now();
        match self.fd.dial(workspace, dst, CONNECT_TIMEOUT) {
            Ok(upstream) => {
                self.observe_handshake(workspace, ProxyMode::Splice, dial_started.elapsed());
                let _flow = FlowGuard::register(
                    &self.flows,
                    &self.flow_ids,
                    workspace,
                    ProxyMode::Splice,
                    &client,
                    &upstream,
                );
                splice(
                    client,
                    upstream,
                    &self.shutdown,
                    &prefix,
                    policy.compiled.policy.tls.resolve_idle_timeout(),
                )
            }
            Err(error) => eprintln!("netd: blind splice to {dst} for {peer} failed: {error}"),
        }
    }

    fn splice(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        workspace: IpAddr,
        dst: SocketAddr,
        peer: SocketAddr,
        prefix: Vec<u8>,
    ) {
        let dial_started = Instant::now();
        match self.fd.dial(workspace, dst, CONNECT_TIMEOUT) {
            Ok(upstream) => {
                self.observe_handshake(workspace, ProxyMode::Splice, dial_started.elapsed());
                let _flow = FlowGuard::register(
                    &self.flows,
                    &self.flow_ids,
                    workspace,
                    ProxyMode::Splice,
                    &client,
                    &upstream,
                );
                splice(
                    client,
                    upstream,
                    &self.shutdown,
                    &prefix,
                    policy.compiled.policy.tls.resolve_idle_timeout(),
                )
            }
            Err(error) => {
                eprintln!("netd: upstream dial to {dst} for {peer} failed: {error}");
                self.bump(|stats| stats.upstream_errors += 1);
            }
        }
    }
}

/// One held proxy slot, released when the connection ends.
struct ConnGuard {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    workspace: IpAddr,
}

impl ConnGuard {
    fn acquire(
        counts: &Arc<Mutex<HashMap<IpAddr, usize>>>,
        stats: &Arc<Mutex<ForwarderStats>>,
        workspace: IpAddr,
    ) -> Option<Self> {
        let mut guard = counts.lock().ok()?;
        let used = guard.get(&workspace).copied().unwrap_or(0);
        let total: usize = guard.values().sum();
        if used >= MAX_PROXIED_PER_WORKSPACE || total >= MAX_PROXIED_TOTAL {
            eprintln!("netd: proxy at capacity ({used} for {workspace}, {total} total); refusing");
            if let Ok(mut stats) = stats.lock() {
                stats.proxy_denied += 1;
            }
            return None;
        }
        guard.insert(workspace, used + 1);
        Some(Self {
            counts: Arc::clone(counts),
            workspace,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.counts.lock() {
            if let Some(used) = guard.get_mut(&self.workspace) {
                *used = used.saturating_sub(1);
                if *used == 0 {
                    guard.remove(&self.workspace);
                }
            }
        }
    }
}

/// Read until the peek decides, the deadline passes, or the client goes
/// away. Returns the verdict plus the consumed prefix, which the splice
/// flushes upstream first (it is already off the client socket). `Err`
/// carries the partial prefix for the same reason; it is only the
/// deadline/client failure, never a peek verdict: malformed and unknown
/// inputs are decisions, not errors.
/// A filtered leg: plaintext TCP or a terminated TLS session. The
/// pump frames reads, writes verbatim, and closes; nothing in it
/// knows which transport it holds.
trait FilterStream: Read + Write + Send {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()>;
    fn shutdown_both(&self) -> std::io::Result<()>;
    /// Abortive close (RST): TCP sets linger-zero; TLS legs can only
    /// shut down (no RST inside a session).
    fn shutdown_reset(&self);
    fn raw_fd(&self) -> std::os::unix::io::RawFd;
}

impl FilterStream for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }

    fn shutdown_reset(&self) {
        set_linger_zero(self);
        let _ = self.shutdown(std::net::Shutdown::Both);
    }

    fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.as_raw_fd()
    }
}

/// The client leg of an interception: the terminated TLS session.
/// Dropping mid-session skips close_notify (framing already
/// completed, so no peer decision hangs on it).
struct TlsServerStream {
    inner: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
}

impl Read for TlsServerStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsServerStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl FilterStream for TlsServerStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.inner.sock.shutdown(std::net::Shutdown::Both)
    }

    fn shutdown_reset(&self) {
        // No RST inside a TLS session: shut down cleanly.
        let _ = self.inner.sock.shutdown(std::net::Shutdown::Both);
    }

    fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.inner.sock.as_raw_fd()
    }
}

/// The upstream leg of an interception: the originated TLS session.
struct TlsClientStream {
    inner: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
}

impl Read for TlsClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl FilterStream for TlsClientStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.inner.sock.shutdown(std::net::Shutdown::Both)
    }

    fn shutdown_reset(&self) {
        let _ = self.inner.sock.shutdown(std::net::Shutdown::Both);
    }

    fn raw_fd(&self) -> std::os::unix::io::RawFd {
        self.inner.sock.as_raw_fd()
    }
}

/// Max requests filtered on one connection. Past it the connection
/// closes (clients reconnect transparently); without a bound, one
/// keep-alive client could spam records forever.
const MAX_FILTERED_REQUESTS: u64 = 1024;
/// Max bytes in one chunk-size line (extensions included).
const MAX_CHUNK_LINE: usize = 16 * 1024;

/// How one relayed exchange ends: filter the next request, close, or
/// hand the rest to the opaque splice (101 protocol switch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExchangeEnd {
    Again,
    Close,
    Splice,
}

/// The T4 byte pump: framed request/response relay between a client
/// and one upstream connection. Heads forward verbatim; bodies stream
/// without buffering past one chunk.
struct FilterPump {
    client: Box<dyn FilterStream>,
    upstream: Box<dyn FilterStream>,
    cbuf: Vec<u8>,
    ubuf: Vec<u8>,
    idle: Duration,
}

impl FilterPump {
    fn new(
        client: Box<dyn FilterStream>,
        upstream: Box<dyn FilterStream>,
        prefix: Vec<u8>,
        idle: Duration,
    ) -> Self {
        let _ = client.set_read_timeout(Some(idle));
        let _ = upstream.set_read_timeout(Some(idle));
        Self {
            client,
            upstream,
            cbuf: prefix,
            ubuf: Vec::new(),
            idle,
        }
    }

    /// Answer on the client leg (denials) and close it. TLS legs
    /// encrypt through the session; duplicating the stream would
    /// corrupt it, so answering owns the pump's handle.
    fn answer(&mut self, bytes: &[u8]) {
        let _ = self.client.write_all(bytes);
        let _ = self.client.flush();
        let _ = self.client.shutdown_both();
    }

    /// Abort the client leg without answering (Reset policy).
    fn reset(&mut self) {
        self.client.shutdown_reset();
    }

    /// Hand the connection to the opaque relay (101 upgrade): flush
    /// buffered bytes first so nothing captured is lost, then copy
    /// both directions until both sides close or idle out.
    fn into_opaque(self, shutdown: &Arc<AtomicBool>) {
        let Self {
            mut client,
            mut upstream,
            cbuf,
            ubuf,
            idle,
        } = self;
        if !ubuf.is_empty() && client.write_all(&ubuf).is_err() {
            return;
        }
        if !cbuf.is_empty() && upstream.write_all(&cbuf).is_err() {
            return;
        }
        relay_opaque(&mut *client, &mut *upstream, shutdown, idle);
    }

    /// Read the next request head from the client. `Ok(None)` is a
    /// clean EOF with nothing buffered; anything truncated or
    /// malformed is an error.
    fn next_request(&mut self) -> std::io::Result<Option<(peek::HttpHead, Vec<u8>)>> {
        loop {
            match peek::parse_request_head(&self.cbuf) {
                Ok(Some((head, used))) => {
                    let bytes: Vec<u8> = self.cbuf.drain(..used).collect();
                    return Ok(Some((head, bytes)));
                }
                Ok(None) => {
                    if !self.fill_client()? {
                        return if self.cbuf.is_empty() {
                            Ok(None)
                        } else {
                            Err(std::io::Error::other("truncated head"))
                        };
                    }
                }
                Err(error) => return Err(std::io::Error::other(error.to_string())),
            }
        }
    }

    fn fill_client(&mut self) -> std::io::Result<bool> {
        if self.cbuf.len() > peek::MAX_HTTP_HEADERS {
            return Err(std::io::Error::other("head too long"));
        }
        let mut chunk = vec![0u8; 4096];
        match self.client.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.cbuf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    fn fill_upstream(&mut self) -> std::io::Result<bool> {
        if self.ubuf.len() > peek::MAX_HTTP_HEADERS {
            return Err(std::io::Error::other("head too long"));
        }
        let mut chunk = vec![0u8; 4096];
        match self.upstream.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.ubuf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }

    /// Relay one allowed exchange: request head (already judged) plus
    /// body, then the response head plus body. Returns how the
    /// connection continues.
    fn relay_exchange(
        &mut self,
        head: &peek::HttpHead,
        head_bytes: &[u8],
    ) -> std::io::Result<ExchangeEnd> {
        self.upstream.write_all(head_bytes)?;
        self.relay_request_body(head)?;
        // Interim 1xx heads relay verbatim until the final status;
        // 101 is final (the switch), not interim.
        let response = loop {
            let (response, used) = self.next_response()?;
            let bytes: Vec<u8> = self.ubuf.drain(..used).collect();
            self.client.write_all(&bytes)?;
            if response.status == 101 || response.status >= 200 {
                break response;
            }
        };
        if response.status == 101 {
            // Switched protocols: the rest is opaque frames, not HTTP.
            return Ok(ExchangeEnd::Splice);
        }
        let must_close = self.relay_response_body(&head.method, &response)?;
        if must_close || head.connection_close || response.connection_close {
            return Ok(ExchangeEnd::Close);
        }
        Ok(ExchangeEnd::Again)
    }

    fn next_response(&mut self) -> std::io::Result<(peek::HttpResponseHead, usize)> {
        loop {
            match peek::parse_response_head(&self.ubuf) {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => {
                    if !self.fill_upstream()? {
                        return Err(std::io::Error::other("truncated head"));
                    }
                }
                Err(error) => return Err(std::io::Error::other(error.to_string())),
            }
        }
    }

    /// Relay exactly `n` bytes from `reader` (+ its buffer) to `writer`.
    fn relay_sized(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        writer: &mut dyn FilterStream,
        mut n: u64,
    ) -> std::io::Result<()> {
        while n > 0 {
            if buffer.is_empty() {
                let mut chunk = vec![0u8; 64 * 1024];
                match reader.read(&mut chunk) {
                    Ok(0) => return Err(std::io::Error::other("truncated body")),
                    Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    Err(error) => return Err(error),
                }
            }
            let take = n.min(buffer.len() as u64) as usize;
            writer.write_all(&buffer.drain(..take).collect::<Vec<u8>>())?;
            n -= take as u64;
        }
        Ok(())
    }

    /// Relay a chunked body verbatim through the terminating chunk and
    /// its trailers. Chunk lines cap at [`MAX_CHUNK_LINE`]; data
    /// streams unbounded (the idle timeout bounds stalls, exactly
    /// like the opaque splice).
    fn relay_chunked(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        writer: &mut dyn FilterStream,
    ) -> std::io::Result<()> {
        loop {
            let line = Self::chunk_line(&mut *reader, buffer, &mut *writer)?;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| std::io::Error::other("bad chunk size"))?;
            if size == 0 {
                // Trailers to the terminating empty line, then done.
                loop {
                    let trailer = Self::chunk_line(&mut *reader, buffer, &mut *writer)?;
                    if trailer.is_empty() {
                        return Ok(());
                    }
                }
            }
            Self::relay_sized(&mut *reader, buffer, &mut *writer, size)?;
            // Each chunk's data ends in CRLF.
            let mut crlf = [0u8; 2];
            Self::read_exact_line(&mut *reader, buffer, &mut crlf)?;
            if crlf != [b'\r', b'\n'] {
                return Err(std::io::Error::other("bad chunk end"));
            }
            writer.write_all(&crlf)?;
        }
    }

    /// Read one CRLF-terminated line, forward it verbatim, and return
    /// it without the terminator.
    fn chunk_line(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        writer: &mut dyn FilterStream,
    ) -> std::io::Result<String> {
        loop {
            if let Some(pos) = buffer.windows(2).position(|window| window == b"\r\n") {
                let line: Vec<u8> = buffer.drain(..pos + 2).collect();
                writer.write_all(&line)?;
                let text = String::from_utf8(line[..pos].to_vec())
                    .map_err(|_| std::io::Error::other("bad chunk line"))?;
                return Ok(text);
            }
            if buffer.len() > MAX_CHUNK_LINE {
                return Err(std::io::Error::other("chunk line too long"));
            }
            let mut chunk = vec![0u8; 4096];
            match reader.read(&mut chunk) {
                Ok(0) => return Err(std::io::Error::other("truncated chunks")),
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                Err(error) => return Err(error),
            }
        }
    }

    fn read_exact_line(
        reader: &mut dyn FilterStream,
        buffer: &mut Vec<u8>,
        out: &mut [u8],
    ) -> std::io::Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if buffer.is_empty() {
                let mut chunk = vec![0u8; 4096];
                match reader.read(&mut chunk) {
                    Ok(0) => return Err(std::io::Error::other("truncated chunks")),
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                    Err(error) => return Err(error),
                }
            }
            let take = (out.len() - filled).min(buffer.len());
            out[filled..filled + take].copy_from_slice(&buffer.drain(..take).collect::<Vec<u8>>());
            filled += take;
        }
        Ok(())
    }

    fn relay_request_body(&mut self, head: &peek::HttpHead) -> std::io::Result<()> {
        if let Some(length) = head.content_length {
            let (reader, buffer, writer) = (&mut self.client, &mut self.cbuf, &mut self.upstream);
            return Self::relay_sized(&mut **reader, buffer, &mut **writer, length);
        }
        if head.chunked {
            let (reader, buffer, writer) = (&mut self.client, &mut self.cbuf, &mut self.upstream);
            return Self::relay_chunked(&mut **reader, buffer, &mut **writer);
        }
        Ok(())
    }

    /// Relay the response body; returns whether the exchange must
    /// close afterwards (unframed bodies run to EOF).
    fn relay_response_body(
        &mut self,
        method: &str,
        response: &peek::HttpResponseHead,
    ) -> std::io::Result<bool> {
        // 1xx, 204, and 304 never carry bodies, whatever the headers
        // claim; HEAD responses describe a body they never send.
        if method.eq_ignore_ascii_case("head") || matches!(response.status, 100..=199 | 204 | 304) {
            return Ok(false);
        }
        if response.chunked {
            let (reader, buffer, writer) = (&mut self.upstream, &mut self.ubuf, &mut self.client);
            Self::relay_chunked(&mut **reader, buffer, &mut **writer)?;
            return Ok(false);
        }
        if let Some(length) = response.content_length {
            let (reader, buffer, writer) = (&mut self.upstream, &mut self.ubuf, &mut self.client);
            Self::relay_sized(&mut **reader, buffer, &mut **writer, length)?;
            return Ok(false);
        }
        // No framing: the body runs to EOF, so this exchange ends the
        // connection however the tokens read. Drain to close.
        loop {
            let mut chunk = vec![0u8; 64 * 1024];
            if !self.ubuf.is_empty() {
                let bytes: Vec<u8> = self.ubuf.drain(..).collect();
                self.client.write_all(&bytes)?;
                continue;
            }
            match self.upstream.read(&mut chunk) {
                Ok(0) => return Ok(true),
                Ok(n) => self.client.write_all(&chunk[..n])?,
                Err(error) => return Err(error),
            }
        }
    }
}

/// Bidirectional opaque relay after a 101 switch: poll both legs,
/// forwarding ready bytes each way, with half-close propagation (one
/// side's EOF shuts the other's write side; the relay ends when both
/// close, error, or idle out). Single-threaded so TLS legs never need
/// shared session state; transport-agnostic so TCP and TLS share it.
/// Legs stay blocking (reads carry the idle timeout): poll only picks
/// the ready direction, so rustls writes never see WouldBlock.
fn relay_opaque(
    client: &mut dyn FilterStream,
    upstream: &mut dyn FilterStream,
    shutdown: &Arc<AtomicBool>,
    idle: Duration,
) {
    let mut client_open = true;
    let mut upstream_open = true;
    let mut last_activity = Instant::now();
    let mut chunk = vec![0u8; 64 * 1024];
    while (client_open || upstream_open) && !shutdown.load(Ordering::Relaxed) {
        if last_activity.elapsed() > idle {
            return;
        }
        let mut fds = [
            libc::pollfd {
                fd: client.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: upstream.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two valid fds, borrowed for the call only.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 1000) };
        if ready < 0 {
            return;
        }
        if ready == 0 {
            continue;
        }
        // Client to upstream.
        if client_open && fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match client.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    client_open = false;
                    let _ = upstream.shutdown_both();
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    if upstream.write_all(&chunk[..n]).is_err() {
                        return;
                    }
                }
            }
        }
        // Upstream to client.
        if upstream_open && fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match upstream.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    upstream_open = false;
                    let _ = client.shutdown_both();
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    if client.write_all(&chunk[..n]).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

fn peek_client(mut client: &TcpStream, peer: SocketAddr) -> Result<(Peeked, Vec<u8>), Vec<u8>> {
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    let mut buffered = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
        match peek::peek(&buffered) {
            PeekResult::Done(peeked) => return Ok((peeked, buffered)),
            PeekResult::NeedMore(want) => {
                let now = Instant::now();
                if now >= deadline {
                    eprintln!("netd: handshake deadline for {peer}");
                    return Err(buffered);
                }
                // Bound the buffer by the largest verdict the peek can
                // still reach; past both caps the peek itself refuses.
                let cap = peek::MAX_TLS_RECORD.max(peek::MAX_HTTP_HEADERS);
                if buffered.len() >= cap {
                    return Ok((Peeked::Invalid(peek::PeekInvalid::HeadersTooLong), buffered));
                }
                if client.set_read_timeout(Some(deadline - now)).is_err() {
                    return Err(buffered);
                }
                let need = want.saturating_sub(buffered.len()).clamp(1, chunk.len());
                match client.read(&mut chunk[..need]) {
                    Ok(0) => return Err(buffered),
                    Ok(n) => buffered.extend_from_slice(&chunk[..n]),
                    Err(_) => return Err(buffered),
                }
            }
        }
    }
}

/// Decide one peeked connection: splice it or answer the denial. Pure
/// over the policy plus the peek, so the adversarial suite pins it
/// without sockets.
fn decide_connection(
    policy: &enclave_netpolicy::policy::Policy,
    host_local_allowed: bool,
    peeked: &Peeked,
    dst: &SocketAddr,
    lists: &dyn ListMatcher,
) -> T3Outcome {
    let soft = policy.mode != Mode::Enforce;
    match peeked {
        Peeked::Tls(hello) => {
            if hello.has_ech && policy.tls.ech == enclave_netpolicy::policy::EchMode::Block {
                return deny_outcome(
                    soft,
                    Reason::EchBlocked,
                    None,
                    None,
                    hello.sni.clone(),
                    None,
                    DenyHow::for_tls(policy),
                );
            }
            match hello.sni.as_deref() {
                None => no_sni_outcome(policy, soft, dst, true),
                Some(sni) => match normalize_name(sni) {
                    Err(_) => no_sni_outcome(policy, soft, dst, true),
                    Ok(name) => {
                        let decision = decide(
                            policy,
                            &RequestCtx {
                                tier: Tier::T3,
                                protocol: Some(Protocol::Tcp),
                                dst_ip: Some(dst.ip()),
                                dst_port: Some(dst.port()),
                                name: Some(name.clone()),
                                url: None,
                                method: None,
                                host_local_allowed,
                            },
                            lists,
                        );
                        apply_name_gate(
                            soft,
                            policy,
                            decision,
                            &name,
                            sni.to_string(),
                            None,
                            DenyHow::for_tls(policy),
                            lists,
                        )
                    }
                },
            }
        }
        Peeked::Http(request) if request.method.eq_ignore_ascii_case("CONNECT") => {
            // CONNECT to the transparent listener is rejected: tunnels
            // are an explicit-mode request (direct dial), never a
            // REDIRECTed one. Handled exactly like unknown bytes.
            unknown_outcome(policy, soft, Some(request.method.clone()))
        }
        Peeked::Http(request) => match request.host.as_deref() {
            None => no_sni_outcome(policy, soft, dst, false),
            Some(host) => match host_name(host) {
                None => no_sni_outcome(policy, soft, dst, false),
                Some(bare) => match normalize_name(&bare) {
                    Err(_) => no_sni_outcome(policy, soft, dst, false),
                    Ok(name) => {
                        let decision = decide(
                            policy,
                            &RequestCtx {
                                tier: Tier::T3,
                                protocol: Some(Protocol::Tcp),
                                dst_ip: Some(dst.ip()),
                                dst_port: Some(dst.port()),
                                name: Some(name.clone()),
                                url: None,
                                method: None,
                                host_local_allowed,
                            },
                            lists,
                        );
                        apply_name_gate(
                            soft,
                            policy,
                            decision,
                            &name,
                            host.to_string(),
                            Some(request.method.clone()),
                            DenyHow::for_http(policy, &request.method, host, &request.target),
                            lists,
                        )
                    }
                },
            },
        },
        Peeked::Unknown => unknown_outcome(policy, soft, None),
        Peeked::Invalid(_) => {
            if soft {
                T3Outcome {
                    verdict: T3Verdict::Splice,
                    record: RecordVerdict::WouldDeny,
                    reason: Reason::UnknownProtocol,
                    rule_id: None,
                    layer: None,
                    name: None,
                    method: None,
                }
            } else {
                T3Outcome {
                    verdict: T3Verdict::Deny(DenyHow::Close),
                    record: RecordVerdict::Deny,
                    reason: Reason::UnknownProtocol,
                    rule_id: None,
                    layer: None,
                    name: None,
                    method: None,
                }
            }
        }
    }
}

/// A named verdict through the T3 name gate. `decide` covers the IP
/// side (deny CIDRs, ceilings, ports); then `name_admitted` covers the
/// SNI/Host itself, which OR'd matchers would otherwise let ride any
/// admitted address. A `decide` deny keeps its attribution; an allow
/// re-resolves to the admitting name rule (`"default"` when the name
/// fell through), so the record names what admitted the SNI.
#[allow(clippy::too_many_arguments)]
fn apply_name_gate(
    soft: bool,
    policy: &enclave_netpolicy::policy::Policy,
    decision: Decision,
    name: &NormalizedName,
    raw: String,
    method: Option<String>,
    deny: DenyHow,
    lists: &dyn ListMatcher,
) -> T3Outcome {
    if decision.verdict == Verdict::Deny {
        return named_outcome(soft, decision, Some(raw), method, deny);
    }
    let gated = match name_admitted(policy, name, lists) {
        Some((rule_id, layer)) => {
            let reason = if rule_id == "default" {
                Reason::Default
            } else if rule_id.starts_with("list:") {
                Reason::List
            } else {
                Reason::Rule
            };
            Decision {
                verdict: Verdict::Allow,
                reason,
                tier: Tier::T3,
                path: Vec::new(),
                terminal: Terminal { rule_id, layer },
                notes: Vec::new(),
                normalized: NormalizedView {
                    host: Some(name.as_str().to_string()),
                    path: None,
                },
            }
        }
        None => Decision {
            verdict: Verdict::Deny,
            reason: Reason::Default,
            tier: Tier::T3,
            path: Vec::new(),
            terminal: Terminal {
                rule_id: "default".to_string(),
                layer: None,
            },
            notes: Vec::new(),
            normalized: NormalizedView {
                host: Some(name.as_str().to_string()),
                path: None,
            },
        },
    };
    named_outcome(soft, gated, Some(raw), method, deny)
}

/// Unknown bytes (and transparent CONNECT, which is rejected the
/// same way): splice only when allowed or soft, else reset.
fn unknown_outcome(
    policy: &enclave_netpolicy::policy::Policy,
    soft: bool,
    method: Option<String>,
) -> T3Outcome {
    let allow = policy.tls.resolve_unknown(policy.effective_default())
        == enclave_netpolicy::policy::UnknownProtocol::Allow;
    if allow || soft {
        T3Outcome {
            verdict: T3Verdict::Splice,
            record: soft_record(soft),
            reason: Reason::UnknownProtocol,
            rule_id: None,
            layer: None,
            name: None,
            method,
        }
    } else {
        T3Outcome {
            verdict: T3Verdict::Deny(DenyHow::Reset),
            record: RecordVerdict::Deny,
            reason: Reason::UnknownProtocol,
            rule_id: None,
            layer: None,
            name: None,
            method,
        }
    }
}

/// A named verdict: allow splices; deny answers per mode.
fn named_outcome(
    soft: bool,
    decision: Decision,
    name: Option<String>,
    method: Option<String>,
    deny: DenyHow,
) -> T3Outcome {
    if decision.verdict == Verdict::Allow {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::Allow,
            reason: decision.reason,
            rule_id: Some(decision.terminal.rule_id),
            layer: decision.terminal.layer,
            name,
            method,
        };
    }
    if soft {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::WouldDeny,
            reason: decision.reason,
            rule_id: Some(decision.terminal.rule_id),
            layer: decision.terminal.layer,
            name,
            method,
        };
    }
    T3Outcome {
        verdict: T3Verdict::Deny(deny),
        record: RecordVerdict::Deny,
        reason: decision.reason,
        rule_id: Some(decision.terminal.rule_id),
        layer: decision.terminal.layer,
        name,
        method,
    }
}

/// No usable SNI/Host: splice only when the destination is CIDR-authorized
/// or the policy allows it; otherwise deny with `no_sni`.
fn no_sni_outcome(
    policy: &enclave_netpolicy::policy::Policy,
    soft: bool,
    dst: &SocketAddr,
    tls: bool,
) -> T3Outcome {
    if policy.tls.allow_no_sni {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: soft_record(soft),
            reason: Reason::NoSni,
            rule_id: None,
            layer: None,
            name: None,
            method: None,
        };
    }
    if let Some((rule_id, layer)) = cidr_allows(policy, dst.ip()) {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: soft_record(soft),
            reason: Reason::Rule,
            rule_id: Some(rule_id),
            layer,
            name: None,
            method: None,
        };
    }
    if soft {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::WouldDeny,
            reason: Reason::NoSni,
            rule_id: None,
            layer: None,
            name: None,
            method: None,
        };
    }
    T3Outcome {
        verdict: T3Verdict::Deny(if tls {
            DenyHow::for_tls(policy)
        } else {
            DenyHow::Close
        }),
        record: RecordVerdict::Deny,
        reason: Reason::NoSni,
        rule_id: None,
        layer: None,
        name: None,
        method: None,
    }
}

/// A splice that a soft mode allowed despite the verdict records
/// `would_deny`; hard allows record `allow`.
fn soft_record(soft: bool) -> RecordVerdict {
    if soft {
        RecordVerdict::WouldDeny
    } else {
        RecordVerdict::Allow
    }
}

/// A policy deny with attribution, for ECH and other pre-decision denies.
#[allow(clippy::too_many_arguments)]
fn deny_outcome(
    soft: bool,
    reason: Reason,
    rule_id: Option<String>,
    layer: Option<Layer>,
    name: Option<String>,
    method: Option<String>,
    deny: DenyHow,
) -> T3Outcome {
    if soft {
        return T3Outcome {
            verdict: T3Verdict::Splice,
            record: RecordVerdict::WouldDeny,
            reason,
            rule_id,
            layer,
            name,
            method,
        };
    }
    T3Outcome {
        verdict: T3Verdict::Deny(deny),
        record: RecordVerdict::Deny,
        reason,
        rule_id,
        layer,
        name,
        method,
    }
}

/// Strip a Host header value to a bare name: drop userinfo, brackets,
/// port, and one trailing dot. Empty or unparseable hosts refuse.
fn host_name(host: &str) -> Option<String> {
    let without_userinfo = host.split('@').next_back()?;
    let bare = if let Some(inner) = without_userinfo
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next())
    {
        inner
    } else {
        without_userinfo.split(':').next()?
    };
    let bare = bare.strip_suffix('.').unwrap_or(bare);
    if bare.is_empty() {
        return None;
    }
    Some(bare.to_string())
}

/// An explicit request's destination: the host (name or IP literal,
/// brackets stripped) and port to resolve and dial. `connect` marks
/// CONNECT tunnels (head consumed, `200` then raw splice) versus
/// plain requests (whole request forwarded).
struct ExplicitTarget {
    host: String,
    port: u16,
    connect: bool,
}

/// Parse an explicit request target. CONNECT takes authority-form
/// (`host:port`, port required); absolute-form takes `http(s)://`
/// URLs (default ports by scheme); origin-form (and `OPTIONS *`)
/// takes the destination from the Host header (default port 80). A
/// Host header disagreeing with an explicit authority is ambiguity,
/// not a fallback, so it rejects.
fn parse_explicit_target(method: &str, target: &str, host: Option<&str>) -> Option<ExplicitTarget> {
    if method.eq_ignore_ascii_case("CONNECT") {
        let (name, port) = split_host_port(target, None)?;
        if let Some(header) = host {
            let bare = host_name(header)?;
            if !bare.eq_ignore_ascii_case(&name) {
                return None;
            }
        }
        return Some(ExplicitTarget {
            host: name,
            port,
            connect: true,
        });
    }
    if let Some(scheme_end) = target.find("://") {
        let (scheme, rest) = target.split_at(scheme_end);
        let default = if scheme.eq_ignore_ascii_case("http") {
            80
        } else if scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            return None;
        };
        let rest = &rest["://".len()..];
        let authority = match rest.find('/') {
            Some(index) => &rest[..index],
            None => rest,
        };
        let (name, port) = split_host_port(authority, Some(default))?;
        if let Some(header) = host {
            let bare = host_name(header)?;
            if !bare.eq_ignore_ascii_case(&name) {
                return None;
            }
        }
        return Some(ExplicitTarget {
            host: name,
            port,
            connect: false,
        });
    }
    if target == "*" || target.starts_with('/') {
        let header = host?;
        let bare = host_name(header)?;
        let (_, port) = split_host_port(header, Some(80))?;
        return Some(ExplicitTarget {
            host: bare,
            port,
            connect: false,
        });
    }
    None
}

/// Split `host[:port]`, brackets stripped. `default` fills a missing
/// port; `None` default requires one (CONNECT). Bare IPv6 without
/// brackets is ambiguous with `host:port`, so it rejects; bracketed
/// literals pass through for the IP-literal check downstream.
fn split_host_port(authority: &str, default: Option<u16>) -> Option<(String, u16)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (inner, port) = rest.split_once(']')?;
        if inner.is_empty() {
            return None;
        }
        if port.is_empty() {
            return Some((inner.to_string(), default?));
        }
        let digits = port.strip_prefix(':')?;
        return Some((inner.to_string(), parse_port(digits)?));
    }
    match authority.rsplit_once(':') {
        Some((host, digits)) => {
            if host.is_empty() || host.contains(':') {
                return None;
            }
            Some((host.to_string(), parse_port(digits)?))
        }
        None => Some((authority.to_string(), default?)),
    }
}

/// Offset just past the header terminator, mirroring the peek's
/// done rule (first `\r\n\r\n`). `None` only when the prefix never
/// held a complete head, which the peek guarantees against.
fn head_end(prefix: &[u8]) -> Option<usize> {
    prefix
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn parse_port(digits: &str) -> Option<u16> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port: u16 = digits.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

/// Explicit-mode policy denial: always the HTTP answer (403 or bare
/// close per `http`), since the client speaks HTTP by construction.
/// CONNECT denials label the tunnel target as the request.
fn explicit_deny_how(
    policy: &enclave_netpolicy::policy::Policy,
    method: &str,
    host: &str,
    target: &str,
) -> DenyHow {
    DenyHow::for_http(policy, method, host, target)
}

/// Answer a malformed explicit request: plain 400, no policy detail.
fn answer_bad_request(mut client: TcpStream, body: &str) {
    let response = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = client.write_all(response.as_bytes());
    let _ = client.shutdown(std::net::Shutdown::Both);
}

/// Answer an explicit request whose upstream is unreachable: 502, not
/// a policy verdict (the decision already allowed).
fn answer_bad_gateway(mut client: TcpStream) {
    let body = "Upstream unreachable\n";
    let response = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = client.write_all(response.as_bytes());
    let _ = client.shutdown(std::net::Shutdown::Both);
}

/// Whether a CIDR-only allow rule covers `ip`: the "destination in
/// static_allow" half of the no-SNI rule. Rules naming domains cannot
/// except (nameless access to a named resource needs its name), and
/// URL-bearing rules cannot except (their conditions are unevaluated
/// below T4), mirroring the rebinding exception. Returns the first
/// covering rule for attribution.
fn cidr_allows(
    policy: &enclave_netpolicy::policy::Policy,
    ip: IpAddr,
) -> Option<(String, Option<Layer>)> {
    for layer in [
        Layer::System,
        Layer::Project,
        Layer::Template,
        Layer::Workspace,
    ] {
        let Some(layer_policy) = policy.layers.get(&layer) else {
            continue;
        };
        for rule in &layer_policy.rules {
            if rule.action != Action::Allow || !rule.urls.is_empty() || !rule.domains.is_empty() {
                continue;
            }
            if rule.cidrs.iter().any(|cidr| cidr.contains(ip)) {
                return Some((rule.id.clone(), Some(layer)));
            }
        }
    }
    None
}

impl DenyHow {
    fn for_tls(policy: &enclave_netpolicy::policy::Policy) -> Self {
        match policy.response.tls {
            TlsResponse::Alert => Self::TlsAlert,
            TlsResponse::Close => Self::Close,
        }
    }

    fn for_http(
        policy: &enclave_netpolicy::policy::Policy,
        method: &str,
        host: &str,
        target: &str,
    ) -> Self {
        match policy.response.http {
            HttpResponse::Reset => Self::Close,
            HttpResponse::Page403 => {
                let path = target.split(['?', '#']).next().unwrap_or(target);
                let request = format!("{method} http://{host}{path}");
                Self::Http403 { request }
            }
        }
    }
}

/// Answer one denial on the client connection. The 403 attribution is
/// filled by the caller after the decision returns it.
fn answer_deny(
    mut client: TcpStream,
    how: DenyHow,
    policy: &WorkspacePolicy,
    rule_id: Option<&str>,
    layer: Option<Layer>,
) {
    match how {
        DenyHow::Close => {
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
        DenyHow::Reset => {
            set_linger_zero(&client);
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
        DenyHow::TlsAlert => {
            let _ = client.write_all(&TLS_ALERT_ACCESS_DENIED);
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
        DenyHow::Http403 { request } => {
            let response = render_http403(
                &policy.compiled.policy,
                rule_id,
                layer,
                &policy.workspace_name,
                &request,
            );
            let _ = client.write_all(&response);
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The 403 block page, shared by the TCP answer path and the filter
/// pump (whose legs may be TLS sessions, not sockets). The workspace
/// prints by name: an address means nothing to the operator holding
/// this page, and the explain hint takes the name.
fn render_http403(
    policy: &enclave_netpolicy::policy::Policy,
    rule_id: Option<&str>,
    layer: Option<Layer>,
    workspace: &str,
    request: &str,
) -> Vec<u8> {
    let mut body = String::from("Blocked by Enclave network policy\n");
    if policy.tls.reveal_rule {
        if let Some(rule) = rule_id {
            let layer = layer
                .map(|layer| format!("{layer:?}").to_lowercase() + " layer")
                .unwrap_or_else(|| "policy".to_string());
            body.push_str(&format!("rule: {rule} ({layer})\n"));
        }
    }
    body.push_str(&format!("request: {request}\n"));
    if !workspace.is_empty() {
        body.push_str(&format!(
            "explain: enclave network explain {workspace} {request}\n"
        ));
    }
    format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

fn set_linger_zero(stream: &TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// The pre-NAT destination, recovered from conntrack. The query
/// succeeds even when the socket was never NATed, returning the local
/// address (proven live: direct dials report the listener itself), so
/// callers compare against `local_addr`: equal means direct, different
/// means REDIRECTed. `None` only on query failure.
fn original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    unsafe {
        let mut addr: libc::sockaddr_storage = std::mem::zeroed();
        let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut libc::sockaddr_storage as *mut libc::c_void,
            &mut length,
        ) != 0
        {
            return None;
        }
        if addr.ss_family as libc::c_int != libc::AF_INET {
            return None;
        }
        let sin = &*(&addr as *const libc::sockaddr_storage as *const libc::sockaddr_in);
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    }
}

/// Bidirectional copy until either side ends, idles out, or shuts
/// down. The peeked prefix flushes upstream first: it is already off
/// the client socket, and dropping it would corrupt the stream.
fn splice(
    client: TcpStream,
    mut upstream: TcpStream,
    shutdown: &Arc<AtomicBool>,
    prefix: &[u8],
    idle: Duration,
) {
    if !prefix.is_empty() && upstream.write_all(prefix).is_err() {
        return;
    }
    let shutdown_up = Arc::clone(shutdown);
    let mut client_reader = match client.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let mut upstream_writer = match upstream.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let feeder = std::thread::Builder::new()
        .name("netd-splice-up".to_string())
        .spawn(move || {
            copy_until_end(&mut client_reader, &mut upstream_writer, &shutdown_up, idle);
            // Write-only: the client half-closed (busybox `nc` does on
            // stdin EOF), but the reply still comes back on this side;
            // `Both` would discard it.
            let _ = upstream_writer.shutdown(std::net::Shutdown::Write);
        });
    let mut upstream_reader = upstream;
    let mut client_writer = client;
    copy_until_end(&mut upstream_reader, &mut client_writer, shutdown, idle);
    let _ = client_writer.shutdown(std::net::Shutdown::Write);
    if let Ok(thread) = feeder {
        let _ = thread.join();
    }
}

fn copy_until_end(
    reader: &mut dyn FilterStream,
    writer: &mut dyn FilterStream,
    shutdown: &Arc<AtomicBool>,
    idle: Duration,
) {
    reader.set_read_timeout(Some(idle)).ok();
    let mut buffer = vec![0u8; 16384];
    while !shutdown.load(Ordering::Relaxed) {
        match reader.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => {
                if writer.write_all(&buffer[..n]).is_err() {
                    return;
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::TimedOut
                    || error.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return;
            }
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
    use enclave_netpolicy::decide::EmptyLists;
    use enclave_netpolicy::policy::{
        AdminFlags, DefaultAction, DnsPolicy, Layer, RawLayerDocument,
    };
    use enclave_netpolicy::rule::{Action as RuleAction, EnforcementLevel, RawRule};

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
        let blocked =
            decide_connection(&policy, false, &peeked, &dst("93.184.216.34"), &EmptyLists);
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
        let observed =
            decide_connection(&soft, false, &Peeked::Unknown, &dst("8.8.8.8"), &EmptyLists);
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

    fn explicit_target(
        method: &str,
        target: &str,
        host: Option<&str>,
    ) -> Option<(String, u16, bool)> {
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
            held.push(
                ConnGuard::acquire(&counts, &stats, workspace).expect("headroom below the cap"),
            );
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
            let mut conn =
                rustls::ClientConnection::new(Arc::new(config), name).expect("client conn");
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
        let tls =
            TlsInterception::with_roots_for_test(issuer.clone(), roots).expect("interception");

        // Origin stub: real TLS (its own leaf), scripted HTTP, and a
        // transcript proving what arrived decrypted.
        let (origin_leaf, origin_key) =
            enclave_ca::issue_leaf(&issuer, "o.test").expect("origin leaf");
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
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
                );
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
                let name =
                    rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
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
            let upstream_conn =
                rustls::ClientConnection::new(Arc::clone(tls.client_config()), name)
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
        let denied =
            decide_connection(&policy, false, &request, &dst("93.184.216.34"), &EmptyLists);
        assert!(matches!(denied.verdict, T3Verdict::Deny(DenyHow::Reset)));
        assert_eq!(denied.record, RecordVerdict::Deny);
        assert_eq!(denied.reason, Reason::UnknownProtocol);
        assert_eq!(denied.method.as_deref(), Some("CONNECT"));
    }
}
