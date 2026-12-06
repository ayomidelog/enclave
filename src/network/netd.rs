//! Daemon side of `enclave-netd`: spawn, supervise, consume records.
//!
//! One supervisor thread per daemon owns the child lifecycle: spawn, wait
//! for `Ready`, pump records into the decision store, and on exit back off
//! and respawn. `ensure_running` starts it lazily and blocks until the
//! first `Ready`, so callers never point a workspace at a resolver that is
//! not up yet. `shutdown` stops the child so no resolver is orphaned
//! holding the DNS port.

use std::collections::HashMap;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use enclave_netd::control::{
    connect, read_line, send_line, DaemonToNetd, ForwarderStats, NetdToDaemon, READY_TIMEOUT,
    SNAPSHOT_INSTALL_TIMEOUT, STATS_QUERY_TIMEOUT,
};
use enclave_netd::fdpass::{recv_frame, send_fd, send_frame, FdClient};
use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::AdminFlags;

use super::decision_log;
use super::ipam::NETD_IP;
use crate::hostcmd::HostCommand;

const NETD_PORT: u16 = 53;
/// Override for the `enclave-netd` binary (tests, custom layouts).
const NETD_BINARY_ENV: &str = "ENCLAVE_NETD_BIN";
const NETD_BINARY_NAME: &str = "enclave-netd";
const ENSURE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_RETRY: Duration = Duration::from_millis(50);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(8);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Most T1 set entries one workspace may hold. Past this,
/// insertions refuse and resolutions fail closed with SERVFAIL.
const SET_CAP_PER_WORKSPACE: u64 = 65_536;
/// Insertion request rate per workspace: sustained rate and burst.
const INSERT_RATE_PER_SEC: f64 = 200.0;
const INSERT_BURST: f64 = 1000.0;
/// Most addresses one insertion request may carry. Answers are bounded by
/// packet size, so anything past this is a misbehaving `netd`, not DNS.
const MAX_ADDRS_PER_REQUEST: usize = 1024;
/// Daemon-side clamp on insertion TTLs: the effective max plus grace.
const MAX_INSERT_TTL_SECS: u64 = 3610;
/// Capacity events are loud by design, but not 200 times a second.
const CAPACITY_EVENT_INTERVAL: Duration = Duration::from_secs(60);

/// How to reach and launch one `netd` generation.
pub struct NetdOptions {
    pub binary: PathBuf,
    pub listen: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
    pub control: PathBuf,
}

struct SupervisorState {
    running: bool,
    ready: bool,
    shutdown: Arc<AtomicBool>,
    child: Option<Child>,
    control_write: Option<UnixStream>,
    broker: Option<Arc<crate::daemon::events::EventBroker>>,
    enforcer_healthy: bool,
}

impl SupervisorState {
    fn new() -> Self {
        Self {
            running: false,
            ready: false,
            shutdown: Arc::new(AtomicBool::new(false)),
            child: None,
            control_write: None,
            broker: None,
            enforcer_healthy: true,
        }
    }
}

static STATE: OnceLock<Mutex<SupervisorState>> = OnceLock::new();

fn state() -> &'static Mutex<SupervisorState> {
    STATE.get_or_init(|| Mutex::new(SupervisorState::new()))
}

fn lock() -> std::sync::MutexGuard<'static, SupervisorState> {
    state().lock().unwrap_or_else(|error| error.into_inner())
}

/// Hand the supervisor the daemon's event broker. Called once at daemon
/// startup, next to the legacy proxy's own broker handoff.
pub fn set_event_broker(broker: Arc<crate::daemon::events::EventBroker>) {
    lock().broker = Some(broker);
}

/// The daemon side of the narrow set-insertion channel.
///
/// `netd` holds no `CAP_NET_ADMIN`: every T1 set insertion round-trips
/// here, where the daemon validates the workspace, the policy generation,
/// the rate, and the capacity before running one `nft add element`. The
/// production gate lives in a global; the logic takes `&mut` so tests
/// drive their own gate without touching supervision state.
struct InsertionGate {
    /// Policy most recently pushed per workspace IP.
    applied: HashMap<IpAddr, AppliedInfo>,
    /// Installed snapshot versions and their interceptable URL hosts.
    snapshots: HashMap<(String, String), Vec<String>>,
    /// State dir recorded by the first push or install. One daemon
    /// owns one state dir, so removals (which carry no path) reuse
    /// it for the issuer refresh instead of threading it through
    /// every teardown caller.
    state_dir: Option<PathBuf>,
    buckets: HashMap<IpAddr, Bucket>,
    /// Entries admitted per IP since the policy was (re)applied, split
    /// by family for the ipset gauges. Monotonic within a generation:
    /// the kernel expires entries the counter cannot see, so this
    /// over-counts (fail-closed) until the reconciler reads the kernel
    /// truth back.
    counts: HashMap<IpAddr, (u64, u64)>,
    capacity_events: HashMap<IpAddr, Instant>,
}

/// What one workspace currently enforces: the generation `netd` must
/// quote, the rule and allow-list ids in generator order for set
/// attribution, and the interceptable URL hosts feeding the issuing
/// intermediate's name constraints.
struct AppliedInfo {
    generation: u64,
    rule_ids: Vec<String>,
    list_ids: Vec<String>,
    url_hosts: Vec<String>,
    /// Owning project: interception issuers refresh per project, so
    /// each project's intermediate constrains to its own hosts.
    project: String,
    /// Pinned workspace netns for privileged dials and binds. The fd
    /// pins the namespace against pid reuse; `None` (DNS-only push,
    /// dead runtime) refuses dials until a push pins one.
    netns: Option<Arc<std::fs::File>>,
}

/// Where one insertion lands: the shared default sets, a rule's
/// per-rule sets, or an allow-list's per-list sets.
enum InsertSets {
    Shared,
    Rule(usize),
    List(usize),
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl InsertionGate {
    fn new() -> Self {
        Self {
            applied: HashMap::new(),
            snapshots: HashMap::new(),
            state_dir: None,
            buckets: HashMap::new(),
            counts: HashMap::new(),
            capacity_events: HashMap::new(),
        }
    }

    fn set_applied(&mut self, workspace: IpAddr, info: AppliedInfo) {
        self.applied.insert(workspace, info);
        self.buckets.remove(&workspace);
        self.counts.remove(&workspace);
    }

    /// Per-project hosts any live policy may intercept, each with the
    /// installed snapshot URL hosts added. Snapshots install globally
    /// (one version serves every project), so every project's union
    /// carries them: a safe superset, matching the old global union's
    /// tightness. Each project's intermediate constrains to its set.
    fn issuer_unions(&self) -> std::collections::BTreeMap<String, Vec<String>> {
        let mut unions: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for applied in self.applied.values() {
            unions
                .entry(applied.project.clone())
                .or_default()
                .extend(applied.url_hosts.iter().cloned());
        }
        let snapshot_hosts: Vec<String> = self
            .snapshots
            .values()
            .flat_map(|hosts| hosts.iter().cloned())
            .collect();
        for union in unions.values_mut() {
            union.extend(snapshot_hosts.iter().cloned());
            union.sort();
            union.dedup();
        }
        unions
    }

    fn clear(&mut self, workspace: IpAddr) {
        self.applied.remove(&workspace);
        self.buckets.remove(&workspace);
        self.counts.remove(&workspace);
        self.capacity_events.remove(&workspace);
    }

    fn check_generation(&self, workspace: IpAddr, generation: u64) -> Result<(), Refusal> {
        match self.applied.get(&workspace) {
            None => Err(Refusal::UnknownWorkspace),
            Some(applied) if applied.generation == generation => Ok(()),
            Some(_) => Err(Refusal::StaleGeneration),
        }
    }

    /// Push-side generation gate: a push older than the last one sent
    /// for the workspace refuses, so a slow channel-move re-push can
    /// never land after a newer apply and regress `netd`'s table (and
    /// the insertion mapping with it). Equal generations pass: repushes
    /// and consumer re-applies re-send the current document.
    fn check_push(&self, workspace: IpAddr, generation: u64) -> Result<(), Refusal> {
        match self.applied.get(&workspace) {
            None => Ok(()),
            Some(applied) if generation >= applied.generation => Ok(()),
            Some(_) => Err(Refusal::StaleGeneration),
        }
    }

    /// Map `netd`'s rule attribution to its sets. `None` (the decision
    /// came from the default) maps to the shared default sets;
    /// `list:<reference>` maps to that allow-list's sets; anything
    /// unapplied refuses.
    fn insert_target(&self, workspace: IpAddr, rule: Option<&str>) -> Result<InsertSets, Refusal> {
        let Some(rule) = rule else {
            return Ok(InsertSets::Shared);
        };
        let Some(applied) = self.applied.get(&workspace) else {
            return Err(Refusal::UnknownWorkspace);
        };
        if let Some(index) = applied.rule_ids.iter().position(|id| id == rule) {
            return Ok(InsertSets::Rule(index));
        }
        if let Some(index) = applied.list_ids.iter().position(|id| id == rule) {
            return Ok(InsertSets::List(index));
        }
        Err(Refusal::UnknownRule)
    }

    fn consume_rate(&mut self, workspace: IpAddr) -> Result<(), Refusal> {
        let now = Instant::now();
        let bucket = self.buckets.entry(workspace).or_insert(Bucket {
            tokens: INSERT_BURST,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * INSERT_RATE_PER_SEC).min(INSERT_BURST);
        bucket.last = now;
        if bucket.tokens < 1.0 {
            return Err(Refusal::RateLimited);
        }
        bucket.tokens -= 1.0;
        Ok(())
    }

    fn check_cap(&self, workspace: IpAddr, addrs: usize) -> Result<(), Refusal> {
        if Self::held(&self.counts, workspace) + addrs as u64 > SET_CAP_PER_WORKSPACE {
            return Err(Refusal::AtCapacity);
        }
        Ok(())
    }

    fn held(counts: &HashMap<IpAddr, (u64, u64)>, workspace: IpAddr) -> u64 {
        counts.get(&workspace).map(|(v4, v6)| v4 + v6).unwrap_or(0)
    }

    fn commit(&mut self, workspace: IpAddr, addrs: &[IpAddr]) {
        let slot = self.counts.entry(workspace).or_insert((0, 0));
        for addr in addrs {
            match addr {
                IpAddr::V4(_) => slot.0 += 1,
                IpAddr::V6(_) => slot.1 += 1,
            }
        }
    }

    /// Whether a capacity event for this workspace is due (throttled).
    fn capacity_event_due(&mut self, workspace: IpAddr) -> bool {
        let now = Instant::now();
        match self.capacity_events.get(&workspace) {
            Some(last) if now.duration_since(*last) < CAPACITY_EVENT_INTERVAL => false,
            _ => {
                self.capacity_events.insert(workspace, now);
                true
            }
        }
    }
}

/// Where an admitted insertion executes: the workspace netns by pid.
struct InsertTarget {
    sandbox: String,
    workspace: String,
    pid: u32,
}

/// Executes one admitted insertion: pid, v4/v6 sets, addresses, ttl,
/// comment.
type InsertExec<'a> = &'a dyn Fn(u32, &str, &str, &[IpAddr], u64, &str) -> Result<()>;

/// One validated insertion: workspace, generation, name, rule, addresses.
#[allow(clippy::too_many_arguments)]
fn handle_insert(
    gate: &mut InsertionGate,
    workspace_ip: IpAddr,
    generation: u64,
    name: &str,
    rule: Option<&str>,
    addrs: &[IpAddr],
    ttl_secs: u64,
    lookup: &dyn Fn(IpAddr) -> Option<InsertTarget>,
    exec: InsertExec<'_>,
) -> (bool, Option<String>) {
    if addrs.is_empty() {
        return (true, None);
    }
    if addrs.len() > MAX_ADDRS_PER_REQUEST {
        return (false, Some(Refusal::Oversized.reason().to_string()));
    }
    if let Err(refusal) = gate.check_generation(workspace_ip, generation) {
        return (false, Some(refusal.reason().to_string()));
    }
    let target_sets = match gate.insert_target(workspace_ip, rule) {
        Ok(target) => target,
        Err(refusal) => return (false, Some(refusal.reason().to_string())),
    };
    let Some(target) = lookup(workspace_ip) else {
        return (false, Some(Refusal::UnknownWorkspace.reason().to_string()));
    };
    if let Err(refusal) = gate.consume_rate(workspace_ip) {
        tracing::warn!("insertion rate exceeded for workspace {workspace_ip}");
        return (false, Some(refusal.reason().to_string()));
    }
    if let Err(refusal) = gate.check_cap(workspace_ip, addrs.len()) {
        if gate.capacity_event_due(workspace_ip) {
            publish_capacity_event(&target, InsertionGate::held(&gate.counts, workspace_ip));
        }
        return (false, Some(refusal.reason().to_string()));
    }
    let ttl = ttl_secs.clamp(1, MAX_INSERT_TTL_SECS);
    let (set_v4, set_v6) = match target_sets {
        InsertSets::Shared => super::nftgen::insertion_sets(None),
        InsertSets::Rule(index) => super::nftgen::insertion_sets(Some(index)),
        InsertSets::List(index) => super::nftgen::list_insertion_sets(index),
    };
    let comment = format!("{name} {}", rule.unwrap_or("default"));
    if let Err(error) = exec(target.pid, &set_v4, &set_v6, addrs, ttl, &comment) {
        tracing::warn!("nft insertion for {workspace_ip} failed: {error:#}");
        return (false, Some(format!("nft insertion failed: {error:#}")));
    }
    gate.commit(workspace_ip, addrs);
    (true, None)
}

/// Resolve a workspace IP to its owning project through the registry.
/// Unknown addresses (stale pushes for dead workspaces) read as the
/// default project: the push still lands, under the default CA.
fn resolve_project(state_dir: &Path, workspace_ip: IpAddr) -> String {
    let wanted = workspace_ip.to_string();
    crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.assigned_ip.as_deref() == Some(wanted.as_str()) {
                    hit = Some(crate::project::sandbox_project(&sandbox.metadata));
                    break;
                }
            }
        }
        Ok(hit)
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string())
}

/// Resolve a querier IP to its running workspace, mirroring the legacy
/// proxy's source-IP attribution: the registry names the address holder.
fn resolve_insertion_target(state_dir: &Path, workspace_ip: IpAddr) -> Option<InsertTarget> {
    let wanted = workspace_ip.to_string();
    crate::registry::with_registry(state_dir, |registry| {
        let mut hit = None;
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                if workspace.assigned_ip.as_deref() == Some(wanted.as_str()) {
                    if let Some(pid) = workspace.runtime_pid {
                        hit = Some(InsertTarget {
                            sandbox: sandbox.metadata.name.clone(),
                            workspace: workspace.name.clone(),
                            pid,
                        });
                    }
                    break;
                }
            }
        }
        Ok(hit)
    })
    .ok()?
}

/// Execute one admitted insertion against the workspace netns.
fn exec_insertion(
    pid: u32,
    set_v4: &str,
    set_v6: &str,
    addrs: &[IpAddr],
    ttl_secs: u64,
    comment: &str,
) -> Result<()> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        match addr {
            IpAddr::V4(addr) => v4.push(*addr),
            IpAddr::V6(addr) => v6.push(*addr),
        }
    }
    super::nft::admit_addrs(pid, set_v4, set_v6, &v4, &v6, ttl_secs, comment)
}

fn publish_capacity_event(target: &InsertTarget, held: u64) {
    let broker = lock().broker.clone();
    let Some(broker) = broker else {
        return;
    };
    broker.publish(
        enclave_protocol::EventType::NetworkSetCapacityHigh,
        Some(target.sandbox.clone()),
        Some(target.workspace.clone()),
        None,
        serde_json::json!({ "held": held, "cap": SET_CAP_PER_WORKSPACE }),
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    UnknownWorkspace,
    StaleGeneration,
    UnknownRule,
    RateLimited,
    AtCapacity,
    Oversized,
}

impl Refusal {
    fn reason(self) -> &'static str {
        match self {
            Self::UnknownWorkspace => "no policy applied for this workspace",
            Self::StaleGeneration => "insertion is for a superseded policy generation",
            Self::UnknownRule => "insertion names a rule the applied policy does not know",
            Self::RateLimited => "insertion rate exceeded",
            Self::AtCapacity => "workspace T1 set is at capacity",
            Self::Oversized => "insertion carries too many addresses",
        }
    }
}

static GATE: OnceLock<Mutex<InsertionGate>> = OnceLock::new();

fn gate() -> &'static Mutex<InsertionGate> {
    GATE.get_or_init(|| Mutex::new(InsertionGate::new()))
}

fn gate_lock() -> std::sync::MutexGuard<'static, InsertionGate> {
    gate().lock().unwrap_or_else(|error| error.into_inner())
}

static CA_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();

fn ca_lock() -> std::sync::MutexGuard<'static, ()> {
    CA_MUTEX
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

/// Re-sign the issuing intermediate for the current live host set.
/// Every mutation path (push, snapshot install/remove, policy
/// removal) calls this after updating the gate, so concurrent
/// mutations converge: refreshes serialize on the CA mutex and the
/// last one always sees every completed insert. The CA mutex nests
/// outside the gate snapshot, and callers never hold the gate across
/// this call, so no lock order inverts. CA files are daemon-owned;
/// `netd` only reads them.
fn refresh_issuer_union() {
    let _ca = ca_lock();
    let (state_dir, unions) = {
        let gate = gate_lock();
        (gate.state_dir.clone(), gate.issuer_unions())
    };
    // No state dir recorded means no push or install ever landed, so
    // no intermediate exists to refresh; the first push records it.
    let Some(state_dir) = state_dir else {
        return;
    };
    for (project, union) in &unions {
        let ca_dir = crate::project::project_root(&state_dir, project);
        // Created on first need: a project whose policies never
        // intercept grows no CA files at all. An emptied union with
        // an existing CA still refreshes, so the stale issuer (and
        // its constraints) is removed rather than lingering.
        if union.is_empty() && !enclave_ca::ca_cert_path(&ca_dir).is_file() {
            continue;
        }
        if let Err(error) =
            enclave_ca::ensure_ca(&ca_dir).and_then(|_| enclave_ca::refresh_issuer(&ca_dir, union))
        {
            tracing::error!(
                "issuing intermediate refresh failed for project '{project}' ({} hosts): {error:#}",
                union.len()
            );
        }
    }
}

/// Hosts of the interceptable (https or any-scheme) URL rules in a
/// pushed bundle, as constraint bases. Unparseable entries are
/// skipped: `netd` rejects the bundle itself when it compiles it.
fn bundle_url_hosts(bundle: &RawPolicyBundle) -> Vec<String> {
    use enclave_netpolicy::url::{Scheme, UrlPattern};
    let mut hosts: Vec<String> = bundle
        .layers
        .values()
        .flat_map(|layer| layer.rules.iter())
        .flat_map(|rule| rule.urls.iter())
        .filter_map(|raw| UrlPattern::parse(raw).ok())
        .filter(|pattern| matches!(pattern.scheme, Scheme::Https | Scheme::Any))
        .map(|pattern| pattern.host.base().as_str().to_string())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Interceptable URL hosts in an installed snapshot file, loaded
/// through the same reader `netd` enforces so the union names
/// exactly what enforcement can match.
fn snapshot_url_hosts(path: &Path) -> Vec<String> {
    use enclave_netpolicy::url::Scheme;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::warn!(
                "snapshot host scan cannot read {}: {error:#}",
                path.display()
            );
            return Vec::new();
        }
    };
    let entries = match enclave_netpolicy::lists::snapshot::load(&bytes) {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!("snapshot host scan cannot load {}: {error}", path.display());
            return Vec::new();
        }
    };
    let mut hosts: Vec<String> = entries
        .iter()
        .filter_map(|entry| match &entry.kind {
            enclave_netpolicy::lists::EntryKind::Url(pattern)
                if matches!(pattern.scheme, Scheme::Https | Scheme::Any) =>
            {
                Some(pattern.host.base().as_str().to_string())
            }
            _ => None,
        })
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Waiters for snapshot install acks, keyed by request id. Applies
/// block on these so a policy whose lists are not installed never
/// goes live half-gated; a dead `netd` fails them at reap instead
/// of hanging them to the timeout.
struct SnapshotWaits {
    next_id: u64,
    pending: HashMap<u64, std::sync::mpsc::SyncSender<Result<(), String>>>,
}

static SNAPSHOT_WAITS: OnceLock<Mutex<SnapshotWaits>> = OnceLock::new();

fn snapshot_waits() -> &'static Mutex<SnapshotWaits> {
    SNAPSHOT_WAITS.get_or_init(|| {
        Mutex::new(SnapshotWaits {
            next_id: 1,
            pending: HashMap::new(),
        })
    })
}

fn snapshot_waits_lock() -> std::sync::MutexGuard<'static, SnapshotWaits> {
    snapshot_waits()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

fn complete_snapshot_install(id: u64, result: Result<(), String>) {
    let sender = snapshot_waits_lock().pending.remove(&id);
    if let Some(sender) = sender {
        let _ = sender.try_send(result);
    }
}

/// Waiters for live stats snapshots, keyed by request id. Reads never
/// start `netd`: a missing supervisor answers through `send_op`'s
/// loud failure instead of hanging to the timeout.
struct StatsWaits {
    next_id: u64,
    pending: HashMap<u64, std::sync::mpsc::SyncSender<Result<ForwarderStats, String>>>,
}

static STATS_WAITS: OnceLock<Mutex<StatsWaits>> = OnceLock::new();

fn stats_waits() -> &'static Mutex<StatsWaits> {
    STATS_WAITS.get_or_init(|| {
        Mutex::new(StatsWaits {
            next_id: 1,
            pending: HashMap::new(),
        })
    })
}

fn stats_waits_lock() -> std::sync::MutexGuard<'static, StatsWaits> {
    stats_waits()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

fn complete_stats_query(id: u64, result: Result<ForwarderStats, String>) {
    let sender = stats_waits_lock().pending.remove(&id);
    if let Some(sender) = sender {
        let _ = sender.try_send(result);
    }
}

/// Locate the `enclave-netd` binary: explicit override, beside the current
/// executable (including the `deps/` layout under `cargo test`), else PATH.
pub fn netd_binary() -> PathBuf {
    if let Some(path) = std::env::var_os(NETD_BINARY_ENV).map(PathBuf::from) {
        return path;
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(NETD_BINARY_NAME);
            if sibling.is_file() {
                return sibling;
            }
            if dir.file_name().is_some_and(|name| name == "deps") {
                if let Some(profile) = dir.parent() {
                    let candidate = profile.join(NETD_BINARY_NAME);
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
    }
    if let Some(found) = search_path(NETD_BINARY_NAME) {
        return found;
    }
    PathBuf::from(NETD_BINARY_NAME)
}

fn search_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

/// Upstream resolvers for `netd`: the host's, minus `netd` itself (a host
/// that resolves through the monitor address would otherwise loop).
fn netd_upstreams() -> Result<Vec<SocketAddr>> {
    let avoid = format!("{NETD_IP}:53")
        .parse::<SocketAddr>()
        .expect("netd addr");
    let upstreams: Vec<SocketAddr> = super::dns::resolver_ips()
        .into_iter()
        .map(|ip| SocketAddr::new(ip, NETD_PORT))
        .filter(|upstream| *upstream != avoid)
        .collect();
    if upstreams.is_empty() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            "no upstream resolvers for enclave-netd (host resolv.conf is empty or loops back)",
        ));
    }
    Ok(upstreams)
}

/// Assign the resolver address to the bridge if it is not there yet.
fn ensure_netd_address() -> Result<()> {
    let output = HostCommand::new("ip")
        .args(["addr", "show", "dev", super::bridge::BRIDGE_NAME])
        .run()
        .context("failed to inspect bridge addresses")?;
    if output.stdout_text().contains(&format!("inet {NETD_IP}/")) {
        return Ok(());
    }
    if let Err(error) = HostCommand::new("ip")
        .args([
            "addr",
            "add",
            &format!("{NETD_IP}/32"),
            "dev",
            super::bridge::BRIDGE_NAME,
        ])
        .run_checked()
    {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            format!("failed to assign {NETD_IP} to the bridge: {error:#}"),
        ));
    }
    Ok(())
}

/// Start supervision with production defaults: the resolver address on the
/// bridge and the host's upstreams. Blocks until the first `Ready`.
pub fn ensure_running(state_dir: &Path) -> Result<()> {
    ensure_netd_address()?;
    let control = state_dir.join("network").join("netd.sock");
    ensure_running_with(
        state_dir,
        NetdOptions {
            binary: netd_binary(),
            listen: format!("{NETD_IP}:{NETD_PORT}").parse().expect("netd addr"),
            upstreams: netd_upstreams()?,
            control,
        },
    )
}

/// Start supervision with explicit options (tests drive loopback here).
/// Blocks until the first `Ready` or the timeout.
pub fn ensure_running_with(state_dir: &Path, options: NetdOptions) -> Result<()> {
    {
        let mut guard = lock();
        if guard.running {
            return Ok(());
        }
        if !options.binary.is_file() {
            bail!(
                "enclave-netd binary not found at {}",
                options.binary.display()
            );
        }
        guard.running = true;
        guard.ready = false;
        guard.shutdown = Arc::new(AtomicBool::new(false));
    }
    if let Some(parent) = options.control.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let state_dir = state_dir.to_path_buf();
    serve_fd_channel(&state_dir)?;
    std::thread::Builder::new()
        .name("netd-supervisor".to_string())
        .spawn(move || supervise(state_dir, options))
        .context("failed to spawn netd supervisor")?;
    // The supervisor retries forever, so the timeout here is the failure
    // signal: no Ready in time means every generation failed fast.
    let deadline = Instant::now() + ENSURE_TIMEOUT;
    loop {
        if lock().ready {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("enclave-netd did not become ready within 15s; see daemon log");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Push one workspace's enforcing policy to `netd`, starting supervision
/// when needed. The caller pre-compiles the bundle (the apply path does):
/// `netd` recompiles with the same flags and enforces what it compiled.
/// Records the generation so insertions from anything older refuse.
#[allow(clippy::too_many_arguments)]
pub fn set_policy(
    state_dir: &Path,
    workspace_ip: IpAddr,
    workspace_name: String,
    generation: u64,
    bundle: RawPolicyBundle,
    admin: AdminFlags,
    ipv6_egress: bool,
    rule_ids: Vec<String>,
    list_ids: Vec<String>,
    runtime: Option<(u32, Option<u64>)>,
    doh: Option<String>,
) -> Result<()> {
    ensure_running(state_dir)?;
    let (runtime_pid, runtime_starttime_ticks) = runtime.unzip();
    // Check, send, and record under one gate guard: concurrent pushes
    // serialize, and a stale loser refuses instead of regressing the
    // table. Lock order is gate-then-control everywhere (the pump
    // already nests them that way), so this cannot deadlock.
    let mut gate = gate_lock();
    if let Err(refusal) = gate.check_push(workspace_ip, generation) {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyApplyFailed,
            format!(
                "stale policy push for {workspace_ip} refused: {}",
                refusal.reason()
            ),
        ));
    }
    let url_hosts = bundle_url_hosts(&bundle);
    // Pin the runtime netns for privileged dials before the push goes
    // live: the pid and starttime are the daemon's own metadata, so a
    // failed pin means a dead runtime and dials refuse until re-push.
    let netns = runtime_pid.and_then(|pid| {
        enclave_netd::enforce::pin_netns(pid, runtime_starttime_ticks.flatten()).map(Arc::new)
    });
    let project = resolve_project(state_dir, workspace_ip);
    let ca_dir = crate::project::project_root(state_dir, &project);
    send_op(&DaemonToNetd::SetPolicy {
        workspace_ip,
        workspace_name,
        generation,
        bundle,
        admin,
        ipv6_egress,
        host_local_allowed: super::allow_host_local(),
        runtime_pid,
        runtime_starttime_ticks: runtime_starttime_ticks.flatten(),
        doh,
        ca_dir: Some(ca_dir),
    })?;
    gate.set_applied(
        workspace_ip,
        AppliedInfo {
            generation,
            rule_ids,
            list_ids,
            url_hosts,
            project,
            netns,
        },
    );
    gate.state_dir = Some(state_dir.to_path_buf());
    drop(gate);
    refresh_issuer_union();
    Ok(())
}

/// Install one resolved snapshot into `netd`, waiting for its ack.
/// Fails closed (timeout or refusal) so applies never go live
/// half-gated on lists.
pub fn install_snapshot(state_dir: &Path, resolved: &super::lists::ResolvedSnapshot) -> Result<()> {
    ensure_running(state_dir)?;
    let (id, receiver) = {
        let mut waits = snapshot_waits_lock();
        let id = waits.next_id;
        waits.next_id += 1;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        waits.pending.insert(id, sender);
        (id, receiver)
    };
    if let Err(error) = send_op(&DaemonToNetd::SnapshotInstall {
        id,
        name: resolved.name.clone(),
        version: resolved.version.clone(),
        path: resolved.path.clone(),
        digest: resolved.digest.clone(),
        entry_count: resolved.entry_count as u64,
    }) {
        complete_snapshot_install(id, Err("control write failed".to_string()));
        return Err(error);
    }
    match receiver.recv_timeout(SNAPSHOT_INSTALL_TIMEOUT) {
        Ok(Ok(())) => {
            let hosts = snapshot_url_hosts(&resolved.path);
            let mut gate = gate_lock();
            gate.snapshots
                .insert((resolved.name.clone(), resolved.version.clone()), hosts);
            gate.state_dir = Some(state_dir.to_path_buf());
            drop(gate);
            refresh_issuer_union();
            Ok(())
        }
        Ok(Err(error)) => Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyApplyFailed,
            format!(
                "snapshot {}@{} refused by enclave-netd: {error}",
                resolved.name, resolved.version
            ),
        )),
        Err(_) => {
            complete_snapshot_install(id, Err("install timed out".to_string()));
            Err(crate::error::coded(
                crate::error::ErrorCode::NetworkPolicyApplyFailed,
                format!(
                    "snapshot {}@{} install timed out",
                    resolved.name, resolved.version
                ),
            ))
        }
    }
}

/// Whether supervision has a ready generation. The scrape reads
/// this rather than querying: a scrape must not start the supervisor.
pub(crate) fn is_ready() -> bool {
    lock().ready
}

/// The project's current interceptable hosts for CA rotation
/// re-signing. Empty when nothing is pushed.
pub(crate) fn project_url_hosts(project: &str) -> Vec<String> {
    gate_lock()
        .issuer_unions()
        .get(project)
        .cloned()
        .unwrap_or_default()
}

/// Held insertion counts per workspace IP, split by family, for the
/// ipset gauges. Over-counts like the gate (fail-closed); entries the
/// kernel expired still read until the next apply resets the counter.
pub(crate) fn insertion_counts() -> Vec<(IpAddr, u64, u64)> {
    gate_lock()
        .counts
        .iter()
        .map(|(ip, (v4, v6))| (*ip, *v4, *v6))
        .collect()
}

/// Read the live forwarder counters from the running `netd`. Unlike
/// installs this never starts the supervisor: a missing `netd` fails
/// with `NetworkEnforcerUnavailable` so callers can report it down.
pub fn stats_snapshot() -> Result<ForwarderStats> {
    let (id, receiver) = {
        let mut waits = stats_waits_lock();
        let id = waits.next_id;
        waits.next_id += 1;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        waits.pending.insert(id, sender);
        (id, receiver)
    };
    if let Err(error) = send_op(&DaemonToNetd::StatsRequest { id }) {
        complete_stats_query(id, Err("control write failed".to_string()));
        return Err(error);
    }
    match receiver.recv_timeout(STATS_QUERY_TIMEOUT) {
        Ok(Ok(stats)) => Ok(stats),
        Ok(Err(error)) => Err(crate::error::coded(
            crate::error::ErrorCode::NetworkEnforcerUnavailable,
            format!("enclave-netd stats query failed: {error}"),
        )),
        Err(_) => {
            complete_stats_query(id, Err("stats query timed out".to_string()));
            Err(crate::error::coded(
                crate::error::ErrorCode::NetworkEnforcerUnavailable,
                "enclave-netd stats query timed out".to_string(),
            ))
        }
    }
}

/// Ensure every list a compiled policy references is installed in
/// `netd`: resolve each reference against the store, then install
/// with ack. Fails the apply closed on the first miss.
pub fn ensure_policy_snapshots(
    state_dir: &Path,
    policy: &enclave_netpolicy::policy::Policy,
) -> Result<()> {
    for layer in policy.layers.values() {
        for list in &layer.lists {
            let (name, reference) =
                super::lists::split_reference(&list.reference).ok_or_else(|| {
                    crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!("malformed list reference '{}'", list.reference),
                    )
                })?;
            let resolved =
                super::lists::resolve(state_dir, &name, &reference).map_err(|error| {
                    crate::error::coded(
                        crate::error::ErrorCode::NetworkPolicyInvalid,
                        format!(
                            "unresolvable list reference '{}': {error:#}",
                            list.reference
                        ),
                    )
                })?;
            install_snapshot(state_dir, &resolved)?;
        }
    }
    Ok(())
}

/// Ensure the built-in DoH names snapshot is installed in `netd` and
/// return its exact reference for the policy push. Seeds on first use;
/// fails the apply closed when the seed or install fails, so DoH
/// endpoints never resolve past an uninstalled matcher.
pub fn ensure_doh_builtin(state_dir: &Path) -> Result<String> {
    let resolved = super::lists::ensure_builtin(state_dir, super::lists::BUILTIN_DOH_NAMES)?;
    install_snapshot(state_dir, &resolved)?;
    Ok(format!("{}@{}", resolved.name, resolved.version))
}

/// Addresses not already covered by the static DoH networks. The
/// dynamic feed skips covered addresses: re-adding a permanent static
/// element with a TTL would convert it to an expiring one, opening a
/// bypass when it lapses. Load failures feed everything (protective:
/// a missed insert opens a bypass, a redundant one only refreshes).
fn doh_uncovered_addrs(state_dir: &Path, addrs: &[IpAddr]) -> Vec<IpAddr> {
    let covered = || -> Result<Vec<bool>> {
        let resolved = super::lists::ensure_builtin(state_dir, super::lists::BUILTIN_DOH_NETWORKS)?;
        let bytes = std::fs::read(&resolved.path)?;
        let entries = enclave_netpolicy::lists::snapshot::load(&bytes)?;
        let rules: Vec<_> = entries
            .iter()
            .filter_map(|entry| match &entry.kind {
                enclave_netpolicy::lists::parse::EntryKind::Cidr(rule) => Some(rule),
                _ => None,
            })
            .collect();
        Ok(addrs
            .iter()
            .map(|addr| rules.iter().any(|rule| rule.contains(*addr)))
            .collect())
    };
    match covered() {
        Ok(covered) => addrs
            .iter()
            .zip(covered)
            .filter(|(_, skip)| !skip)
            .map(|(addr, _)| *addr)
            .collect(),
        Err(error) => {
            tracing::warn!("doh coverage check failed, feeding all: {error:#}");
            addrs.to_vec()
        }
    }
}

/// Static networks behind the built-in DoH endpoints, in nft `addr/bits`
/// spelling split by family. Installed into the T1 doh sets at apply.
pub fn doh_network_elements(state_dir: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let resolved = super::lists::ensure_builtin(state_dir, super::lists::BUILTIN_DOH_NETWORKS)?;
    let bytes = std::fs::read(&resolved.path)?;
    let entries = enclave_netpolicy::lists::snapshot::load(&bytes)?;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for entry in &entries {
        if let enclave_netpolicy::lists::parse::EntryKind::Cidr(rule) = &entry.kind {
            if rule.is_ipv6() {
                v6.push(rule.as_cidr());
            } else {
                v4.push(rule.as_cidr());
            }
        }
    }
    Ok((v4, v6))
}

/// Feed resolved DoH endpoint addresses into the workspace's T1 doh
/// sets. Same gating as policy insertions (generation, rate, capacity)
/// with fixed target sets: no rule attribution, since the matcher that
/// decided lives in `netd`, not the policy.
#[allow(clippy::too_many_arguments)]
fn handle_insert_doh(
    gate: &mut InsertionGate,
    workspace_ip: IpAddr,
    generation: u64,
    name: &str,
    addrs: &[IpAddr],
    ttl_secs: u64,
    uncovered: &dyn Fn(&[IpAddr]) -> Vec<IpAddr>,
    lookup: &dyn Fn(IpAddr) -> Option<InsertTarget>,
    exec: InsertExec<'_>,
) -> (bool, Option<String>) {
    // Covered addresses admit without executing: they are already
    // protected permanently, and re-adding them with a TTL would
    // convert the static element into an expiring one.
    let fresh = uncovered(addrs);
    if fresh.is_empty() {
        return (true, None);
    }
    if fresh.len() > MAX_ADDRS_PER_REQUEST {
        return (false, Some(Refusal::Oversized.reason().to_string()));
    }
    if let Err(refusal) = gate.check_generation(workspace_ip, generation) {
        return (false, Some(refusal.reason().to_string()));
    }
    let Some(target) = lookup(workspace_ip) else {
        return (false, Some(Refusal::UnknownWorkspace.reason().to_string()));
    };
    if let Err(refusal) = gate.consume_rate(workspace_ip) {
        tracing::warn!("doh insertion rate exceeded for workspace {workspace_ip}");
        return (false, Some(refusal.reason().to_string()));
    }
    if let Err(refusal) = gate.check_cap(workspace_ip, fresh.len()) {
        if gate.capacity_event_due(workspace_ip) {
            publish_capacity_event(&target, InsertionGate::held(&gate.counts, workspace_ip));
        }
        return (false, Some(refusal.reason().to_string()));
    }
    let ttl = ttl_secs.clamp(1, MAX_INSERT_TTL_SECS);
    let comment = format!("{name} doh-feed");
    if let Err(error) = exec(target.pid, "doh_v4", "doh_v6", &fresh, ttl, &comment) {
        tracing::warn!("nft doh insertion for {workspace_ip} failed: {error:#}");
        return (false, Some(format!("nft insertion failed: {error:#}")));
    }
    gate.commit(workspace_ip, &fresh);
    (true, None)
}

/// Drop deleted list versions from `netd`'s store. Fire-and-forget
/// like policy removal: a `netd` that is down has nothing to drop,
/// and callers only name versions no live policy references.
pub fn remove_snapshots(name: &str, versions: &[String]) {
    for version in versions {
        if let Err(error) = send_op(&DaemonToNetd::SnapshotRemove {
            name: name.to_string(),
            version: version.clone(),
        }) {
            tracing::debug!("snapshot removal for {name}@{version} did not send: {error:#}");
        }
        gate_lock()
            .snapshots
            .remove(&(name.to_string(), version.clone()));
    }
    refresh_issuer_union();
}

/// Drop one workspace's policy from `netd` and the insertion gate. The
/// gate clears first, so insertions stop admitting even when `netd` is
/// already gone; a send failure then only logs, because a restarted `netd`
/// comes back with an empty table anyway.
pub fn remove_policy(workspace_ip: IpAddr) {
    gate_lock().clear(workspace_ip);
    if let Err(error) = send_op(&DaemonToNetd::RemovePolicy { workspace_ip }) {
        tracing::debug!("netd policy removal for {workspace_ip} did not send: {error:#}");
    }
    refresh_issuer_union();
}

/// Serve the privileged helper channel: `netd` cannot `setns` or mark
/// sockets, so it asks here and the daemon dials upstream sockets and
/// binds in-netns listeners on its behalf, passing the finished
/// sockets back. One thread per connection, one request per
/// connection: the handler thread joins the workspace netns itself
/// and exits after replying, so the join cannot leak anywhere.
fn serve_fd_channel(state_dir: &Path) -> Result<()> {
    let path = FdClient::channel_path(state_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&path)
        .with_context(|| format!("failed to bind {}", path.display()))?;
    std::thread::Builder::new()
        .name("netd-fd-channel".to_string())
        .spawn(move || {
            for conn in listener.incoming() {
                match conn {
                    Ok(stream) => {
                        std::thread::Builder::new()
                            .name("netd-fd-request".to_string())
                            .spawn(move || serve_fd_request(stream))
                            .ok();
                    }
                    Err(error) => tracing::debug!("fd channel accept failed: {error:#}"),
                }
            }
        })
        .context("failed to spawn fd channel")?;
    Ok(())
}

fn serve_fd_request(stream: std::os::unix::net::UnixStream) {
    let mut stream = stream;
    let reply = match recv_frame(&mut stream)
        .map_err(|error| error.to_string())
        .and_then(|json| {
            serde_json::from_slice::<NetdToDaemon>(&json).map_err(|error| error.to_string())
        }) {
        Ok(NetdToDaemon::DialRequest {
            id,
            workspace_ip,
            dst,
            timeout_ms,
        }) => match dial_for_workspace(workspace_ip, dst, Duration::from_millis(timeout_ms)) {
            Ok(fd) => (id, fd_pass_result(id, true, None), Some(fd)),
            Err(error) => (id, fd_pass_result(id, false, Some(error)), None),
        },
        Ok(NetdToDaemon::BindRequest { id, workspace_ip }) => {
            match bind_for_workspace(workspace_ip) {
                Ok(fd) => (id, fd_pass_result(id, true, None), Some(fd)),
                Err(error) => (id, fd_pass_result(id, false, Some(error)), None),
            }
        }
        Ok(_) => return,
        Err(error) => {
            tracing::debug!("fd channel bad request: {error}");
            return;
        }
    };
    let (id, result, fd) = reply;
    let json = match serde_json::to_vec(&result) {
        Ok(json) => json,
        Err(error) => {
            tracing::debug!("fd reply {id} unserializable: {error}");
            return;
        }
    };
    if send_frame(&mut stream, &json).is_err() {
        return;
    }
    if let Some(fd) = fd {
        let _ = send_fd(&stream, fd.as_raw_fd());
    }
}

fn fd_pass_result(id: u64, ok: bool, error: Option<String>) -> DaemonToNetd {
    DaemonToNetd::FdResult { id, ok, error }
}

/// The pinned netns for a live workspace, refusing unknown workspaces
/// and DNS-only pushes. The pin (opened at push from the daemon's own
/// runtime metadata) makes pid reuse impossible: the fd names the
/// namespace, not the pid.
fn helper_netns(workspace_ip: IpAddr) -> Result<Arc<std::fs::File>, String> {
    gate_lock()
        .applied
        .get(&workspace_ip)
        .and_then(|applied| applied.netns.clone())
        .ok_or_else(|| format!("no live workspace for {workspace_ip}"))
}

/// Dial `dst` from the workspace netns with the upstream mark, so the
/// T3 DNAT skips the socket instead of looping it back and the T1
/// sets gate the leg exactly as if the workload had dialed it.
/// Runs on the request thread, which exits right after.
fn dial_for_workspace(
    workspace_ip: IpAddr,
    dst: std::net::SocketAddr,
    timeout: Duration,
) -> Result<std::os::fd::OwnedFd, String> {
    let netns = helper_netns(workspace_ip)?;
    // SAFETY: this thread serves one request and exits; the join
    // cannot leak into anything else.
    if unsafe { libc::setns(netns.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let domain = if dst.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|error| error.to_string())?;
    let mark: libc::c_uint = super::ipam::NETD_UPSTREAM_MARK;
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
        return Err(std::io::Error::last_os_error().to_string());
    }
    socket
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    socket
        .connect_timeout(&dst.into(), timeout.max(Duration::from_millis(1)))
        .map_err(|error| error.to_string())?;
    socket
        .set_nonblocking(false)
        .map_err(|error| error.to_string())?;
    Ok(socket.into())
}

/// Bind the T3 listener inside the workspace netns. Runs on the
/// request thread, which exits right after.
fn bind_for_workspace(workspace_ip: IpAddr) -> Result<std::os::fd::OwnedFd, String> {
    use std::net::{IpAddr as Ip, Ipv4Addr};
    let netns = helper_netns(workspace_ip)?;
    // SAFETY: this thread serves one request and exits; the join
    // cannot leak into anything else.
    if unsafe { libc::setns(netns.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(|error| error.to_string())?;
    socket
        .set_reuse_address(true)
        .map_err(|error| error.to_string())?;
    socket
        .bind(&socket2::SockAddr::from(std::net::SocketAddr::from((
            Ip::V4(Ipv4Addr::UNSPECIFIED),
            super::ipam::NETD_PROXY_PORT,
        ))))
        .map_err(|error| error.to_string())?;
    socket.listen(128).map_err(|error| error.to_string())?;
    socket
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    Ok(socket.into())
}

/// Send one op to the current generation. Fails loud when no generation
/// is up: callers must not mistake a dropped policy push for enforcement.
fn send_op(op: &DaemonToNetd) -> Result<()> {
    let mut guard = lock();
    let Some(control) = guard.control_write.as_mut() else {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkEnforcerUnavailable,
            "enclave-netd is not running",
        ));
    };
    send_line(control, op).map_err(|error| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkEnforcerUnavailable,
            format!("enclave-netd control write failed: {error:#}"),
        )
    })
}

/// Stop supervision and the child. Bounded by [`SHUTDOWN_GRACE`]; the
/// supervisor thread exits itself once the child is gone.
pub fn shutdown() {
    let child = lock().child.take();
    let mut control = lock().control_write.take();
    lock().shutdown.store(true, Ordering::Relaxed);
    if let Some(control) = control.as_mut() {
        let _ = send_line(control, &DaemonToNetd::Shutdown);
    }
    if let Some(mut child) = child {
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    tracing::warn!("enclave-netd ignored shutdown; killing");
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }
    lock().running = false;
}

fn supervise(state_dir: PathBuf, options: NetdOptions) {
    let shutdown = lock().shutdown.clone();
    let mut backoff = Duration::from_secs(1);
    while !shutdown.load(Ordering::Relaxed) {
        match run_generation(&state_dir, &options, &shutdown) {
            Ok(()) => {
                backoff = Duration::from_secs(1);
                mark_enforcer_unhealthy("generation exited");
            }
            Err(error) => {
                tracing::warn!("enclave-netd generation failed: {error:#}");
                mark_enforcer_unhealthy(&format!("{error:#}"));
            }
        }
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
    lock().running = false;
}

/// Record a failed generation: the first failure publishes
/// `enforcer_unhealthy`; retries stay silent until a generation
/// reports ready again (which publishes `enforcer_recovered`).
/// Shutdown exits never publish: stopping is not a failure.
fn mark_enforcer_unhealthy(reason: &str) {
    let mut guard = lock();
    if guard.shutdown.load(Ordering::Relaxed) || !guard.enforcer_healthy {
        return;
    }
    guard.enforcer_healthy = false;
    if let Some(broker) = guard.broker.clone() {
        broker.publish(
            enclave_protocol::EventType::NetworkEnforcerUnhealthy,
            None,
            None,
            None,
            serde_json::json!({ "reason": reason }),
        );
    }
}

fn mark_enforcer_recovered() {
    let mut guard = lock();
    if guard.enforcer_healthy {
        return;
    }
    guard.enforcer_healthy = true;
    if let Some(broker) = guard.broker.clone() {
        broker.publish(
            enclave_protocol::EventType::NetworkEnforcerRecovered,
            None,
            None,
            None,
            serde_json::json!({}),
        );
    }
}

/// One child from spawn to EOF. `Ok` means it lived and exited (or we are
/// shutting down); `Err` means it never got going.
fn run_generation(
    state_dir: &Path,
    options: &NetdOptions,
    shutdown: &Arc<AtomicBool>,
) -> Result<()> {
    let mut command = Command::new(&options.binary);
    command
        .arg("--listen")
        .arg(options.listen.to_string())
        .arg("--control")
        .arg(&options.control)
        .arg("--state-dir")
        .arg(state_dir);
    for upstream in &options.upstreams {
        command.arg("--upstream").arg(upstream.to_string());
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let child = command
        .spawn()
        .with_context(|| format!("failed to spawn {}", options.binary.display()))?;
    lock().child = Some(child);
    let stream = connect_control(&options.control, shutdown)?;
    stream.set_read_timeout(Some(READY_TIMEOUT)).ok();
    let mut reader = BufReader::new(stream.try_clone().context("clone control")?);
    let first = read_line(&mut reader).context("read netd greeting")?;
    let ready = first
        .as_deref()
        .map(str::trim)
        .and_then(|line| serde_json::from_str::<NetdToDaemon>(line).ok());
    if !matches!(ready, Some(NetdToDaemon::Ready { .. })) {
        bail!("enclave-netd did not report ready (got {first:?})");
    }
    lock().ready = true;
    lock().control_write = stream.try_clone().ok();
    tracing::info!("enclave-netd is ready");
    mark_enforcer_recovered();
    // The pump runs first: repush installs snapshots synchronously and
    // blocks on their acks, so the ack reader must already be live or
    // the first install deadlocks the generation to its timeout.
    let pump_state = state_dir.to_path_buf();
    let pump_shutdown = Arc::clone(shutdown);
    let pump_thread = std::thread::Builder::new()
        .name("netd-pump".to_string())
        .spawn(move || pump(&pump_state, &mut reader, &pump_shutdown))
        .context("spawn netd pump")?;
    repush_all_policies(state_dir);
    let _ = pump_thread.join();
    reap_child();
    Ok(())
}

/// Daemon boot: live runtimes keep their kernel state (T1 sets survive),
/// but `netd` died with the old daemon. Respawn supervision — whose spawn
/// path repushes — when any live workspace holds a document; otherwise
/// leave supervision lazy. A failure only warns: the next policy write
/// spawns supervision anyway.
pub(crate) fn repush_at_startup(state_dir: &Path) {
    if collect_push_list(state_dir).is_empty() {
        return;
    }
    if let Err(error) = ensure_running(state_dir) {
        tracing::warn!("netd respawn at startup failed; policies repush on next write: {error:#}");
    }
}

/// Re-push every live workspace's policy to a fresh generation.
///
/// A restarted `netd` comes back with an empty table, which would forward
/// unfiltered until the next policy change. Only workspaces that are
/// running with a verified-live runtime re-push: a stopped workspace's
/// address may already belong to someone else, and pushing its document
/// would enforce a dead policy on a live stranger.
fn repush_all_policies(state_dir: &Path) {
    for (workspace_ip, name, pid, starttime, doc) in collect_push_list(state_dir) {
        push_resolved_policy(state_dir, workspace_ip, name, pid, starttime, &doc);
    }
}

/// Re-push every live policy that follows `name@channel`, after a feed
/// moved the channel. The kernel ruleset needs no touch: list sets
/// are index-addressed, so a channel move changes neither the script
/// nor its digest — only `netd` needs the new snapshot and the
/// re-resolved pins.
pub(crate) fn reapply_list_consumers(state_dir: &Path, name: &str, channel: &str) {
    let reference = format!("{name}@{channel}");
    for (workspace_ip, name, pid, starttime, doc) in collect_push_list(state_dir) {
        let follows = doc
            .bundle
            .layers
            .values()
            .any(|layer| layer.lists.iter().any(|list| list.reference == reference));
        if follows {
            push_resolved_policy(state_dir, workspace_ip, name, pid, starttime, &doc);
        }
    }
}

/// Resolve channels, install snapshots, and push one workspace's
/// policy. Unresolvable references skip the workspace loudly rather
/// than enforcing it half-gated. One fresh-collect retry covers a
/// lost push race (a concurrent apply landed a newer generation, or a
/// channel moved mid-push): the retry re-reads the document and
/// re-resolves, so it converges instead of warning on stale state.
fn push_resolved_policy(
    state_dir: &Path,
    workspace_ip: IpAddr,
    workspace_name: String,
    pid: u32,
    starttime: Option<u64>,
    doc: &super::policy_doc::PolicyDocument,
) {
    if try_push_resolved(state_dir, workspace_ip, workspace_name, pid, starttime, doc).is_ok() {
        return;
    }
    let fresh = collect_push_list(state_dir)
        .into_iter()
        .find(|(ip, _, _, _, _)| *ip == workspace_ip);
    let Some((ip, name, pid, starttime, doc)) = fresh else {
        tracing::warn!("policy repush to {workspace_ip} failed and the workspace is gone");
        return;
    };
    if let Err(error) = try_push_resolved(state_dir, ip, name, pid, starttime, &doc) {
        tracing::error!("policy repush to {workspace_ip} failed: {error}");
    }
}

/// One resolve-install-push attempt, with the failure reason.
fn try_push_resolved(
    state_dir: &Path,
    workspace_ip: IpAddr,
    workspace_name: String,
    pid: u32,
    starttime: Option<u64>,
    doc: &super::policy_doc::PolicyDocument,
) -> Result<(), String> {
    let mut resolved = doc.bundle.clone();
    let governance = super::layers::governance_for_ip(state_dir, workspace_ip)
        .map_err(|error| format!("governance unresolvable: {error:#}"))?;
    super::layers::merge_governance(
        state_dir,
        &mut resolved,
        &governance.project,
        governance.template.as_ref(),
    )
    .map_err(|error| format!("governance unresolvable: {error:#}"))?;
    super::profiles::expand_profiles(state_dir, &mut resolved)
        .map_err(|error| format!("profiles unresolvable: {error:#}"))?;
    super::lists::rewrite_refs_to_exact(state_dir, &mut resolved)
        .map_err(|error| format!("lists unresolvable: {error:#}"))?;
    let compiled = enclave_netpolicy::compiler::compile(resolved.clone(), AdminFlags::default())
        .map_err(|error| format!("stored policy no longer compiles: {error}"))?;
    let rule_ids = super::nftgen::rule_ids_in_order(&compiled.policy);
    let list_ids = super::nftgen::list_ids_in_order(&compiled.policy);
    // Snapshots before the push, like the apply path; a repush that
    // cannot install skips the workspace loudly rather than
    // enforcing it half-gated.
    ensure_policy_snapshots(state_dir, &compiled.policy)
        .map_err(|error| format!("lists not installed: {error:#}"))?;
    let doh = ensure_doh_builtin(state_dir)
        .map_err(|error| format!("doh builtin not installed: {error:#}"))?;
    // The apply path probes once for the ruleset and the push
    // together; the repush honors the same probe so a fresh `netd`
    // never disagrees with the installed ruleset about v6.
    let ipv6_egress = super::veth::ipv6_egress_available(pid);
    set_policy(
        state_dir,
        workspace_ip,
        workspace_name,
        doc.generation,
        resolved,
        AdminFlags::default(),
        ipv6_egress,
        rule_ids,
        list_ids,
        Some((pid, starttime)),
        Some(doh),
    )
    .map_err(|error| format!("{error:#}"))
}

/// Workspaces owed a push: documented, running, and runtime-verified.
#[allow(clippy::type_complexity)]
fn collect_push_list(
    state_dir: &Path,
) -> Vec<(
    IpAddr,
    String,
    u32,
    Option<u64>,
    super::policy_doc::PolicyDocument,
)> {
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for sandbox in registry.sandboxes.values() {
            for workspace in sandbox.workspaces.values() {
                let Some(pid) = workspace.runtime_pid else {
                    continue;
                };
                if !workspace.status.is_running() {
                    continue;
                }
                if !crate::workspace::session_process_matches(
                    pid,
                    workspace.runtime_starttime_ticks,
                ) {
                    continue;
                }
                let Some(ip) = workspace
                    .assigned_ip
                    .as_deref()
                    .and_then(|ip| ip.parse::<IpAddr>().ok())
                else {
                    continue;
                };
                found.push((
                    ip,
                    workspace.name.clone(),
                    pid,
                    workspace.runtime_starttime_ticks,
                    workspace.workspace_path.clone(),
                ));
            }
        }
        Ok(found)
    });
    let mut push = Vec::new();
    for (ip, name, pid, starttime, workspace_path) in found.unwrap_or_default() {
        match super::policy_doc::read_doc(Path::new(&workspace_path)) {
            Ok(Some(doc)) => push.push((ip, name, pid, starttime, doc)),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!("skipping unreadable policy for {ip}: {error:#}");
            }
        }
    }
    push
}

/// Wait for `netd` to bind its control socket, then connect. Gives up on
/// shutdown so `shutdown()` never blocks behind a dead spawn.
fn connect_control(control: &Path, shutdown: &Arc<AtomicBool>) -> Result<UnixStream> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            bail!("shutdown while waiting for enclave-netd control socket");
        }
        match connect(control) {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() < deadline => std::thread::sleep(CONNECT_RETRY),
            Err(error) => return Err(error).context("connect to enclave-netd control"),
        }
    }
}

/// Consume records until EOF or shutdown. Runs on the supervisor thread;
/// one generation, one connection, no interleaving to get wrong.
fn pump(state_dir: &Path, reader: &mut BufReader<UnixStream>, shutdown: &Arc<AtomicBool>) {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        let line = match read_line(reader) {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(error) => {
                let kind = error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind);
                if matches!(
                    kind,
                    Some(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
                ) {
                    continue;
                }
                tracing::warn!("enclave-netd control read failed: {error:#}");
                return;
            }
        };
        match serde_json::from_str::<NetdToDaemon>(line.trim()) {
            Ok(NetdToDaemon::Record(record)) => {
                if let Err(error) = decision_log::ingest(state_dir, *record) {
                    tracing::warn!("decision log ingest failed: {error:#}");
                }
            }
            Ok(NetdToDaemon::Stats(stats)) => {
                tracing::info!(
                    queries = stats.queries,
                    forwarded = stats.forwarded,
                    malformed = stats.dropped_malformed,
                    upstream_errors = stats.upstream_errors,
                    records_dropped = stats.records_dropped,
                    "enclave-netd generation ended"
                );
            }
            Ok(NetdToDaemon::InsertAddrs {
                id,
                workspace_ip,
                generation,
                name,
                rule,
                addrs,
                ttl_secs,
            }) => {
                let (admitted, reason) = handle_insert(
                    &mut gate_lock(),
                    workspace_ip,
                    generation,
                    &name,
                    rule.as_deref(),
                    &addrs,
                    ttl_secs,
                    &|ip| resolve_insertion_target(state_dir, ip),
                    &exec_insertion,
                );
                let result = DaemonToNetd::InsertResult {
                    id,
                    admitted,
                    reason,
                };
                if let Err(error) = send_op(&result) {
                    tracing::warn!("insertion verdict did not send: {error:#}");
                }
            }
            Ok(NetdToDaemon::InsertDoh {
                id,
                workspace_ip,
                generation,
                name,
                addrs,
                ttl_secs,
            }) => {
                let (admitted, reason) = handle_insert_doh(
                    &mut gate_lock(),
                    workspace_ip,
                    generation,
                    &name,
                    &addrs,
                    ttl_secs,
                    &|addrs| doh_uncovered_addrs(state_dir, addrs),
                    &|ip| resolve_insertion_target(state_dir, ip),
                    &exec_insertion,
                );
                let result = DaemonToNetd::InsertResult {
                    id,
                    admitted,
                    reason,
                };
                if let Err(error) = send_op(&result) {
                    tracing::warn!("doh insertion verdict did not send: {error:#}");
                }
            }
            Ok(NetdToDaemon::PolicyRejected {
                workspace_ip,
                error,
            }) => {
                // The daemon pre-compiles every push, so a rejection means
                // version skew with the `netd` binary. Insertions stop
                // admitting for the workspace; the nft layer still holds
                // whatever it was last told, and the error is loud.
                gate_lock().clear(workspace_ip);
                tracing::error!("enclave-netd rejected the policy for {workspace_ip}: {error}");
            }
            Ok(NetdToDaemon::SnapshotInstalled { id, ok, error, .. }) => {
                complete_snapshot_install(
                    id,
                    ok.then_some(()).ok_or_else(|| {
                        error.unwrap_or_else(|| "snapshot install refused".to_string())
                    }),
                );
            }
            Ok(NetdToDaemon::StatsSnapshot { id, stats }) => {
                complete_stats_query(id, Ok(stats));
            }
            Ok(NetdToDaemon::Ready { .. }) => {}
            Ok(NetdToDaemon::DialRequest { id, .. }) | Ok(NetdToDaemon::BindRequest { id, .. }) => {
                tracing::warn!("fd request {id} on the control stream; ignoring");
            }
            Err(error) => tracing::warn!("bad netd control line: {error}"),
        }
    }
}

fn reap_child() {
    let mut guard = lock();
    guard.control_write = None;
    // A dead child answers no acks: fail install waiters now instead
    // of hanging them to the timeout.
    for (_, sender) in snapshot_waits_lock().pending.drain() {
        let _ = sender.try_send(Err("enclave-netd died during install".to_string()));
    }
    for (_, sender) in stats_waits_lock().pending.drain() {
        let _ = sender.try_send(Err("enclave-netd died during stats query".to_string()));
    }
    if let Some(mut child) = guard.child.take() {
        match child.try_wait() {
            Ok(Some(status)) => tracing::debug!("enclave-netd exited: {status}"),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/src/network/netd.rs"]
mod tests;
