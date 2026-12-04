//! Transparent TCP proxy (T3): SNI and HTTP Host enforcement by splice.
//!
//! Workspace 80/443 traffic REDIRECTs here when the policy is `sni` level
//! or above, one listener bound inside each workspace netns. Each
//! connection is answered in four steps: recover the original destination
//! (`SO_ORIGINAL_DST`), peek the first bytes (TLS ClientHello or HTTP
//! request line), decide by SNI/Host against the workspace policy, and
//! either splice upstream or answer the denial. Splicing preserves
//! end-to-end TLS; only N4 interception terminates it.
//!
//! The listener lives in the workspace netns because conntrack is
//! per-netns: a cross-namespace DNAT would blind `SO_ORIGINAL_DST` to
//! the real destination. For the same reason the upstream dial leaves
//! from the workspace's own netns (pinned at push time), so T1 still
//! gates the upstream leg: a spoofed SNI to an unlisted IP dies there
//! even without the consistency check. The dial carries [`UPSTREAM_MARK`]
//! so the T3 REDIRECT rules skip it instead of looping it back in.
//!
//! In monitor/learn the proxy splices everything and records `would_deny`
//! for what enforce mode would have refused, including malformed input:
//! observation must not break connectivity.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{
    decide, name_admitted, Decision, EmptyLists, NormalizedView, Reason, RequestCtx, Terminal,
    Tier, Verdict,
};
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::peek::{self, PeekResult, Peeked};
use enclave_netpolicy::policy::{HttpResponse, Layer, Mode, TlsResponse};
use enclave_netpolicy::rule::{Action, Protocol};

use super::control::ForwarderStats;
use super::enforce::{ObservedTable, PolicyTable, WorkspacePolicy};
use super::record::{DecisionRecord, RecordVerdict};

/// Packet mark on upstream sockets. Mirrors
/// `enclave::network::ipam::NETD_UPSTREAM_MARK`; the two must agree or
/// proxied dials loop back into this listener.
pub const UPSTREAM_MARK: u32 = 0xEAC1;
/// In-netns T3 listen port. Mirrors `enclave::network::ipam::NETD_PROXY_PORT`.
pub const PROXY_PORT: u16 = 8443;
/// PRD 11.5: concurrent proxied connections per workspace.
const MAX_PROXIED_PER_WORKSPACE: usize = 1024;
/// PRD 11.5: total budget to complete the peek, drips included.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Timeout for the upstream TCP connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// PRD 11.5: spliced connections idle this long close.
const SPLICE_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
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
}

struct ListenerHandle {
    shutdown: Arc<AtomicBool>,
    /// Runtime pid whose netns the listener is bound in. Pushes for the
    /// same pid reuse the listener (rebinding races the old accept
    /// thread's exit); a restart's new pid rebinds.
    pid: u32,
}

impl Proxy {
    pub fn new(
        policies: PolicyTable,
        records: mpsc::SyncSender<DecisionRecord>,
        stats: Arc<Mutex<ForwarderStats>>,
        observed: Arc<ObservedTable>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            policies,
            records,
            stats,
            observed,
            shutdown,
            counts: Arc::new(Mutex::new(HashMap::new())),
            listeners: Arc::new(Mutex::new(HashMap::new())),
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
        let Some(pid) = runtime_pid else {
            eprintln!("netd: no runtime pid for {workspace_ip}; T3 refuses until a push names one");
            return;
        };
        if let Ok(listeners) = self.listeners.lock() {
            if listeners
                .get(&workspace_ip)
                .is_some_and(|handle| handle.pid == pid)
            {
                return;
            }
        }
        self.remove_workspace(workspace_ip);
        let netns = policy
            .netns
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(|file| file.try_clone().ok()));
        let Some(netns) = netns else {
            eprintln!("netd: no pinned netns for {workspace_ip}; T3 refuses until a push pins one");
            return;
        };
        match bind_in_netns(&netns) {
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
                    .spawn(move || accept_loop(shared, listener, flag))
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
    }
}

/// Accept until the listener or the process shuts down.
fn accept_loop(shared: Shared, listener: TcpListener, shutdown: Arc<AtomicBool>) {
    listener.set_nonblocking(true).ok();
    while !shutdown.load(Ordering::Relaxed) && !shared.shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let shared = shared.clone();
                if std::thread::Builder::new()
                    .name("netd-proxy-conn".to_string())
                    .spawn(move || shared.serve_conn(stream, peer))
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

/// Bind the T3 listener inside `netns` on a throwaway thread: `setns`
/// joins the calling thread permanently, so it must never run on shared
/// work. Returns the bound socket to the caller.
fn bind_in_netns(netns: &std::fs::File) -> std::io::Result<TcpListener> {
    let ns = netns.try_clone()?;
    let (send, recv) = mpsc::channel();
    std::thread::Builder::new()
        .name("netd-listen-bind".to_string())
        .spawn(move || {
            // SAFETY: this thread exits right after; the namespace join
            // cannot leak anywhere.
            if unsafe { libc::setns(ns.as_raw_fd(), 0) } != 0 {
                let _ = send.send(Err(std::io::Error::last_os_error()));
                return;
            }
            let bound = (|| -> std::io::Result<TcpListener> {
                let socket = socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )?;
                socket.set_reuse_address(true)?;
                socket.bind(&socket2::SockAddr::from(SocketAddr::from((
                    Ipv4Addr::UNSPECIFIED,
                    PROXY_PORT,
                ))))?;
                socket.listen(128)?;
                socket.set_nonblocking(true)?;
                Ok(socket.into())
            })();
            let _ = send.send(bound);
        })
        .map_err(std::io::Error::other)?;
    recv.recv_timeout(Duration::from_secs(10))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "bind thread hung"))?
}

#[derive(Clone)]
struct Shared {
    policies: PolicyTable,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    observed: Arc<ObservedTable>,
    shutdown: Arc<AtomicBool>,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// One connection's verdict: splice it, or answer the denial this way.
enum T3Verdict {
    Splice,
    Deny(DenyHow),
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
    fn policy_for(&self, peer: &IpAddr) -> Option<Arc<WorkspacePolicy>> {
        self.policies.lock().ok()?.get(peer).cloned()
    }

    fn bump(&self, apply: impl FnOnce(&mut ForwarderStats)) {
        if let Ok(mut stats) = self.stats.lock() {
            apply(&mut stats);
        }
    }

    fn emit(&self, record: DecisionRecord) {
        if self.records.try_send(record).is_err() {
            self.bump(|stats| stats.records_dropped += 1);
        }
    }

    fn serve_conn(&self, client: TcpStream, peer: SocketAddr) {
        let workspace = peer.ip();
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
        let Some(original) = original_dst(&client) else {
            eprintln!(
                "netd: proxy connection from {workspace} without an original destination; closing"
            );
            return;
        };
        let (peeked, prefix) = match peek_client(&client, peer) {
            Ok(found) => found,
            Err(prefix) => {
                // Handshake deadline: enforce refuses (nothing to decide
                // on); observe-only modes splice blind, flushing whatever
                // the peek consumed first.
                if policy.compiled.policy.mode == Mode::Enforce {
                    self.emit(self.record(
                        &policy,
                        RecordVerdict::Deny,
                        Reason::Capacity,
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
                self.emit(self.record(
                    &policy,
                    RecordVerdict::WouldDeny,
                    Reason::Capacity,
                    None,
                    None,
                    None,
                    None,
                    Some(original),
                    peer.ip(),
                ));
                self.splice_uninspected(client, &policy, original, peer, prefix);
                return;
            }
        };
        let mut outcome = decide_connection(
            &policy.compiled.policy,
            policy.host_local_allowed,
            &peeked,
            &original,
        );
        // SNI/IP consistency (opt-in): a named allow whose destination
        // the resolver never observed for this workspace is spoofed.
        // Mismatch denies (or logs) per action; soft modes splice with
        // `would_deny` instead of refusing.
        if matches!(outcome.verdict, T3Verdict::Splice)
            && matches!(outcome.record, RecordVerdict::Allow)
            && outcome.name.is_some()
            && policy.compiled.policy.tls.verify_sni_ip
            && !self.observed.contains(workspace, original.ip())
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
                self.splice(client, &policy, original, peer, prefix);
            }
            T3Verdict::Deny(how) => {
                self.bump(|stats| stats.proxy_denied += 1);
                answer_deny(client, how, &policy, rule_id.as_deref(), layer, peer.ip());
            }
        }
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
            workspace: None,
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

    /// Splice after the peek gave up (observe-only modes): the bytes flow
    /// untouched and unjudged.
    fn splice_uninspected(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        dst: SocketAddr,
        peer: SocketAddr,
        prefix: Vec<u8>,
    ) {
        match dial_upstream(policy, dst) {
            Ok(upstream) => splice(client, upstream, &self.shutdown, &prefix),
            Err(error) => eprintln!("netd: blind splice to {dst} for {peer} failed: {error}"),
        }
    }

    fn splice(
        &self,
        client: TcpStream,
        policy: &Arc<WorkspacePolicy>,
        dst: SocketAddr,
        peer: SocketAddr,
        prefix: Vec<u8>,
    ) {
        match dial_upstream(policy, dst) {
            Ok(upstream) => splice(client, upstream, &self.shutdown, &prefix),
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
        if used >= MAX_PROXIED_PER_WORKSPACE {
            eprintln!("netd: workspace {workspace} at proxy capacity; refusing");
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
                            &EmptyLists,
                        );
                        apply_name_gate(
                            soft,
                            policy,
                            decision,
                            &name,
                            sni.to_string(),
                            None,
                            DenyHow::for_tls(policy),
                        )
                    }
                },
            }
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
                            &EmptyLists,
                        );
                        apply_name_gate(
                            soft,
                            policy,
                            decision,
                            &name,
                            host.to_string(),
                            Some(request.method.clone()),
                            DenyHow::for_http(policy, &request.method, host, &request.target),
                        )
                    }
                },
            },
        },
        Peeked::Unknown => {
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
                    method: None,
                }
            } else {
                T3Outcome {
                    verdict: T3Verdict::Deny(DenyHow::Reset),
                    record: RecordVerdict::Deny,
                    reason: Reason::UnknownProtocol,
                    rule_id: None,
                    layer: None,
                    name: None,
                    method: None,
                }
            }
        }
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
) -> T3Outcome {
    if decision.verdict == Verdict::Deny {
        return named_outcome(soft, decision, Some(raw), method, deny);
    }
    let gated = match name_admitted(policy, name, &EmptyLists) {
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
                    punycode_host: Some(name.as_str().to_string()),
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
                punycode_host: Some(name.as_str().to_string()),
            },
        },
    };
    named_outcome(soft, gated, Some(raw), method, deny)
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
    workspace: IpAddr,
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
            let mut body = String::from("Blocked by Enclave network policy\n");
            if policy.compiled.policy.tls.reveal_rule {
                if let Some(rule) = rule_id {
                    let layer = layer
                        .map(|layer| format!("{layer:?}").to_lowercase() + " layer")
                        .unwrap_or_else(|| "policy".to_string());
                    body.push_str(&format!("rule: {rule} ({layer})\n"));
                }
            }
            body.push_str(&format!("request: {request}\n"));
            body.push_str(&format!(
                "explain: enclave network explain {workspace} {request}\n"
            ));
            let response = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(response.as_bytes());
            let _ = client.shutdown(std::net::Shutdown::Both);
        }
    }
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

/// The pre-DNAT destination, recovered from conntrack. `None` when the
/// socket was never NATed (a direct dial at the listener) or the query
/// fails: both refuse, since the proxy only serves redirected traffic.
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

/// Dial upstream from the workspace netns so T1 gates the upstream leg
/// exactly as if the workload had dialed it. The socket carries
/// [`UPSTREAM_MARK`] so the T3 DNAT skips it instead of looping it back.
/// A missing netns (DNS-only push, dead runtime) refuses: fail closed.
fn dial_upstream(policy: &Arc<WorkspacePolicy>, dst: SocketAddr) -> std::io::Result<TcpStream> {
    let netns = policy
        .netns
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().and_then(|file| file.try_clone().ok()))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotConnected, "no pinned netns"))?;
    // SAFETY: this thread serves one connection and exits; it never
    // returns to shared work, so joining the workspace netns cannot leak
    // into anything else. Mirrors the published-port dial path.
    if unsafe { libc::setns(netns.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    let mark: libc::c_uint = UPSTREAM_MARK;
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    socket.set_nonblocking(true)?;
    let dst = socket2::SockAddr::from(dst);
    socket.connect_timeout(&dst, CONNECT_TIMEOUT)?;
    socket.set_nonblocking(false)?;
    Ok(socket.into())
}

/// Bidirectional copy until either side ends, idles out, or shuts
/// down. The peeked prefix flushes upstream first: it is already off
/// the client socket, and dropping it would corrupt the stream.
fn splice(client: TcpStream, mut upstream: TcpStream, shutdown: &Arc<AtomicBool>, prefix: &[u8]) {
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
            copy_until_end(&mut client_reader, &mut upstream_writer, &shutdown_up);
            // Write-only: the client half-closed (busybox `nc` does on
            // stdin EOF), but the reply still comes back on this side;
            // `Both` would discard it.
            let _ = upstream_writer.shutdown(std::net::Shutdown::Write);
        });
    let mut upstream_reader = upstream;
    let mut client_writer = client;
    copy_until_end(&mut upstream_reader, &mut client_writer, shutdown);
    let _ = client_writer.shutdown(std::net::Shutdown::Write);
    if let Ok(thread) = feeder {
        let _ = thread.join();
    }
}

fn copy_until_end(reader: &mut TcpStream, writer: &mut TcpStream, shutdown: &Arc<AtomicBool>) {
    reader.set_read_timeout(Some(SPLICE_IDLE_TIMEOUT)).ok();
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

    use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
    use enclave_netpolicy::policy::{
        AdminFlags, DefaultAction, DnsPolicy, Layer, RawLayerDocument,
    };
    use enclave_netpolicy::rule::{Action as RuleAction, EnforcementLevel, RawRule};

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
        );
        assert!(matches!(allowed.verdict, T3Verdict::Splice));
        assert_eq!(allowed.record, RecordVerdict::Allow);
        assert_eq!(allowed.rule_id.as_deref(), Some("web"));

        let denied = decide_connection(
            &policy,
            false,
            &tls(Some("evil.example")),
            &dst("93.184.216.34"),
        );
        assert!(matches!(denied.verdict, T3Verdict::Deny(DenyHow::Close)));
        assert_eq!(denied.record, RecordVerdict::Deny);

        let http_denied = decide_connection(
            &policy,
            false,
            &http(Some("evil.example")),
            &"93.184.216.34:80".parse().unwrap(),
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
        );
        assert!(matches!(open.verdict, T3Verdict::Splice));
        assert_eq!(open.record, RecordVerdict::Allow);
        assert_eq!(open.rule_id.as_deref(), Some("default"));
        let blocked = decide_connection(
            &policy,
            false,
            &tls(Some("evil.test")),
            &dst("93.184.216.34"),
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
        let covered = decide_connection(&policy, false, &tls(None), &dst("10.20.1.9"));
        assert!(matches!(covered.verdict, T3Verdict::Splice));
        assert_eq!(covered.rule_id.as_deref(), Some("lan"));
        // A domain rule's CIDR does not cover nameless access: the name
        // is required.
        let named = decide_connection(&policy, false, &tls(None), &dst("10.30.1.9"));
        assert!(matches!(named.verdict, T3Verdict::Deny(_)));
        assert_eq!(named.reason, Reason::NoSni);

        let bare = decide_connection(&policy, false, &tls(None), &dst("8.8.8.8"));
        assert!(matches!(bare.verdict, T3Verdict::Deny(_)));
        assert_eq!(bare.reason, Reason::NoSni);

        let mut open = policy;
        open.tls.allow_no_sni = true;
        let permitted = decide_connection(&open, false, &tls(None), &dst("8.8.8.8"));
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
        let blocked = decide_connection(&policy, false, &peeked, &dst("93.184.216.34"));
        assert!(matches!(blocked.verdict, T3Verdict::Deny(_)));
        assert_eq!(blocked.reason, Reason::EchBlocked);

        let mut outer = policy;
        outer.tls.ech = enclave_netpolicy::policy::EchMode::OuterSniOnly;
        let allowed = decide_connection(&outer, false, &peeked, &dst("93.184.216.34"));
        assert!(matches!(allowed.verdict, T3Verdict::Splice));
    }

    #[test]
    fn unknown_and_invalid_follow_mode_and_knob() {
        let policy = policy(DefaultAction::Deny, Vec::new());
        let unknown = decide_connection(&policy, false, &Peeked::Unknown, &dst("8.8.8.8"));
        assert!(matches!(unknown.verdict, T3Verdict::Deny(DenyHow::Reset)));

        let mut soft = policy;
        soft.mode = Mode::Monitor;
        let observed = decide_connection(&soft, false, &Peeked::Unknown, &dst("8.8.8.8"));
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
}
