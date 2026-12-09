use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use enclave_netpolicy::decide::Reason;
use enclave_netpolicy::name::NormalizedName;
use enclave_netpolicy::policy::{HttpResponse, Layer, TlsResponse};

use super::super::control::ForwarderStats;
use super::super::enforce::{ObservedTable, PolicyTable, WorkspacePolicy};
use super::super::record::{DecisionRecord, RecordVerdict};

/// In-netns T3 listen port. Mirrors `enclave::network::ipam::NETD_PROXY_PORT`.
pub const PROXY_PORT: u16 = 8443;

/// concurrent proxied connections per workspace.
pub(crate) const MAX_PROXIED_PER_WORKSPACE: usize = 1024;

/// concurrent proxied connections across all workspaces. Each flow
/// holds threads and sockets, so the per-workspace cap alone would
/// let N workspaces exhaust the process.
pub(crate) const MAX_PROXIED_TOTAL: usize = 4096;

pub(crate) const ACCEPT_POLL: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct Proxy {
    pub(crate) policies: PolicyTable,
    pub(crate) records: mpsc::SyncSender<DecisionRecord>,
    pub(crate) stats: Arc<Mutex<ForwarderStats>>,
    pub(crate) observed: Arc<ObservedTable>,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub(crate) listeners: Arc<Mutex<HashMap<IpAddr, ListenerHandle>>>,
    pub(crate) snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    /// Lazily built TLS interception state. The issuing
    /// intermediate appears only after the first URL-policy push, so
    /// eager construction at boot would pin `None` forever; each
    /// flow retries until it exists. `None` means interception is
    /// unavailable: flows that want it deny rather than splicing
    /// past their URL rules.
    pub(crate) tls: Arc<Mutex<HashMap<PathBuf, Arc<super::super::intercept::TlsInterception>>>>,
    pub(crate) state_dir: PathBuf,
    /// Privileged helper client: upstream dials and in-netns binds
    /// run in the daemon, which passes the finished sockets back.
    pub(crate) fd: super::super::fdpass::FdClient,
    pub(crate) enforcer: Arc<super::super::enforce::Enforcer>,
    pub(crate) upstreams: Arc<Vec<SocketAddr>>,
    pub(crate) flows: FlowTable,
    pub(crate) flow_ids: Arc<AtomicU64>,
}

pub(crate) struct ListenerHandle {
    pub(crate) shutdown: Arc<AtomicBool>,
    /// Runtime pid whose netns the listener is bound in. Pushes for the
    /// same pid reuse the listener (rebinding races the old accept
    /// thread's exit); a restart's new pid rebinds.
    pub(crate) pid: u32,
}

/// Live proxied flows per workspace, tracked so a push can close
/// what the new policy revokes. Entries hold cloned sockets: shutting
/// them wakes the relay loops immediately instead of waiting out
/// idle timeouts.
pub(crate) type FlowTable = Arc<Mutex<HashMap<IpAddr, HashMap<u64, TrackedFlow>>>>;

/// How a flow relays: blind bytes or inspected content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ProxyMode {
    Splice,
    Intercept,
}

impl ProxyMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Splice => "splice",
            Self::Intercept => "intercept",
        }
    }
}

pub(crate) struct TrackedFlow {
    pub(crate) client: TcpStream,
    pub(crate) upstream: TcpStream,
    pub(crate) mode: ProxyMode,
}

/// Unregisters its flow on drop, so the table cannot leak entries no
/// matter how the relay ends.
pub(crate) struct FlowGuard {
    pub(crate) table: FlowTable,
    pub(crate) workspace: IpAddr,
    pub(crate) id: u64,
}

impl FlowGuard {
    pub(crate) fn register(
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
        fd: super::super::fdpass::FdClient,
        enforcer: Arc<super::super::enforce::Enforcer>,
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

    pub(crate) fn shared(&self) -> Shared {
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
                let flag_check = Arc::clone(&flag);
                if std::thread::Builder::new()
                    .name(format!("netd-proxy-{workspace_ip}"))
                    .spawn(move || accept_loop(shared, listener, flag, workspace_ip))
                    .is_err()
                {
                    // The listener is dropped with the failed closure, so
                    // remove the just-inserted handle too: a stale handle
                    // for a dead listener would suppress every retry for
                    // this pid until it changed or was removed.
                    if let Ok(mut listeners) = self.listeners.lock() {
                        if listeners
                            .get(&workspace_ip)
                            .is_some_and(|handle| Arc::ptr_eq(&handle.shutdown, &flag_check))
                        {
                            listeners.remove(&workspace_ip);
                        }
                    }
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
    pub(crate) fn revoke_flows(&self, workspace_ip: IpAddr) {
        let closed = revoke_flows_in(&self.flows, workspace_ip);
        if closed > 0 {
            eprintln!("netd: closed {closed} revoked flows for {workspace_ip}");
        }
    }

    /// Live proxied connections per workspace and mode, counted from
    /// the flow table. The stats query fills `proxy_live` from this.
    pub fn live_snapshot(&self) -> Vec<super::super::control::ProxyLive> {
        match self.flows.lock() {
            Ok(table) => count_live(&table),
            Err(_) => Vec::new(),
        }
    }
}

/// Count live flows per workspace and mode, sorted for stable output.
pub(crate) fn count_live(
    table: &HashMap<IpAddr, HashMap<u64, TrackedFlow>>,
) -> Vec<super::super::control::ProxyLive> {
    let mut counts: HashMap<(IpAddr, ProxyMode), u64> = HashMap::new();
    for (workspace, flows) in table.iter() {
        for flow in flows.values() {
            *counts.entry((*workspace, flow.mode)).or_default() += 1;
        }
    }
    let mut live: Vec<super::super::control::ProxyLive> = counts
        .into_iter()
        .map(
            |((workspace, mode), connections)| super::super::control::ProxyLive {
                workspace,
                mode: mode.as_str().to_string(),
                connections,
            },
        )
        .collect();
    live.sort_by(|a, b| (a.workspace, &a.mode).cmp(&(b.workspace, &b.mode)));
    live
}

pub(crate) fn revoke_flows_in(table: &FlowTable, workspace_ip: IpAddr) -> usize {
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
pub(crate) fn accept_loop(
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
pub(crate) struct Shared {
    pub(crate) policies: PolicyTable,
    pub(crate) records: mpsc::SyncSender<DecisionRecord>,
    pub(crate) stats: Arc<Mutex<ForwarderStats>>,
    pub(crate) observed: Arc<ObservedTable>,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub(crate) snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    pub(crate) tls: Arc<Mutex<HashMap<PathBuf, Arc<super::super::intercept::TlsInterception>>>>,
    pub(crate) state_dir: PathBuf,
    pub(crate) fd: super::super::fdpass::FdClient,
    pub(crate) enforcer: Arc<super::super::enforce::Enforcer>,
    pub(crate) upstreams: Arc<Vec<SocketAddr>>,
    pub(crate) flows: FlowTable,
    pub(crate) flow_ids: Arc<AtomicU64>,
}

/// One connection's verdict: splice it, or answer the denial this way.
pub(crate) enum T3Verdict {
    Splice,
    Deny(DenyHow),
}

/// Whether a spliced TLS flow intercepts: go with the normalized SNI,
/// splice as before, or deny (attribution impossible or CA missing —
/// splicing would bypass the URL rules that want this host).
pub(crate) enum Intercept {
    Go(NormalizedName),
    Splice,
    Deny(Reason),
}

pub(crate) enum DenyHow {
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
pub(crate) struct T3Outcome {
    pub(crate) verdict: T3Verdict,
    pub(crate) record: RecordVerdict,
    pub(crate) reason: Reason,
    pub(crate) rule_id: Option<String>,
    pub(crate) layer: Option<Layer>,
    /// SNI/Host for the record, when one parsed.
    pub(crate) name: Option<String>,
    pub(crate) method: Option<String>,
}

/// One held proxy slot, released when the connection ends.
pub(crate) struct ConnGuard {
    pub(crate) counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub(crate) workspace: IpAddr,
}

impl ConnGuard {
    pub(crate) fn acquire(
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

/// How one relayed exchange ends: filter the next request, close, or
/// hand the rest to the opaque splice (101 protocol switch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExchangeEnd {
    Again,
    Close,
    Splice,
}

impl DenyHow {
    pub(crate) fn for_tls(policy: &enclave_netpolicy::policy::Policy) -> Self {
        match policy.response.tls {
            TlsResponse::Alert => Self::TlsAlert,
            TlsResponse::Close => Self::Close,
        }
    }

    pub(crate) fn for_http(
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
