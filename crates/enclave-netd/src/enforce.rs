//! Policy-enforcing DNS evaluation.
//!
//! Workspaces with a pushed policy resolve through [`Enforcer::handle`]:
//! the queried name is decided at T2, denied names answer per `on_deny`,
//! and allowed names forward upstream with answer post-processing
//! (rebinding filter, CNAME deny-scan, TTL clamp, ECH strip). Admitted
//! addresses reach the T1 sets through [`InsertClient`]; `netd` relays an
//! answer only after the daemon admits its addresses, and fails closed
//! (SERVFAIL) on refusal or timeout. Workspaces without a policy never
//! reach this module: the forwarder serves them unfiltered as before.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use enclave_netpolicy::decide::{
    collapse_with_answers, decide, matches_deny, Decision, ListMatcher, Match3, Reason, RequestCtx,
    Tier, Verdict,
};
use enclave_netpolicy::name::{normalize_name, NormalizedName};
use enclave_netpolicy::policy::{CnameMode, Mode, OnDeny};
use enclave_netpolicy::rule::{Action, Protocol};

use super::control::{send_line, ForwarderStats, NetdToDaemon, INSERT_TIMEOUT};
use super::dns_wire;
use super::forwarder::{forward_tcp, forward_udp};
use super::record::{DecisionRecord, RecordVerdict};

/// Grace past the effective TTL on T1 set entries, so a connection that
/// starts as an entry expires still finds it.
pub const SET_GRACE_SECS: u64 = 10;
/// Cap on cached answers across all workspaces; FIFO with lazy deletion.
pub const CACHE_CAP: usize = 4096;
/// Negative-cache TTL when the authority section carries no usable SOA.
const NEGATIVE_DEFAULT_SECS: u64 = 60;
/// How long a follower waits for the leader's upstream answer before
/// querying itself. Covers the upstream timeout plus post-processing.
const FLIGHT_WAIT: Duration = Duration::from_secs(8);
/// Longest CNAME chain followed before the scan stops (loops).
const MAX_CNAME_HOPS: usize = 16;
/// Upstream list for policies without explicit upstreams comes from the
/// forwarder; a policy never sends upstream traffic from a workspace.
const DNS_PORT: u16 = 53;

/// One workspace's enforcing policy, as pushed by the daemon.
pub struct WorkspacePolicy {
    pub generation: u64,
    /// Human workspace name for block pages and records (empty when
    /// an older sender pushed without one).
    pub workspace_name: String,
    pub compiled: enclave_netpolicy::compiler::CompiledPolicy,
    /// URL-scoped projection for T4 (see
    /// [`Policy::url_projection`](enclave_netpolicy::policy::Policy::url_projection)):
    /// `None` when no rule carries URL matchers. Computed once per
    /// push so the per-request path pays no clone.
    pub url_scoped: Option<enclave_netpolicy::policy::Policy>,
    pub ipv6_egress: bool,
    pub host_local_allowed: bool,
    /// Exact built-in DoH reference whose matching answers feed the T1
    /// doh sets. `None` disables the dynamic feed.
    pub doh: Option<String>,
    /// Project CA dir holding this workspace's issuing intermediate.
    /// `None` means the daemon state dir (the default project).
    pub ca_dir: Option<std::path::PathBuf>,
}

/// Open and pin `/proc/<pid>/ns/net`, refusing when `expected` names a
/// different process. `None` expected skips validation (the attach path's
/// pid is a just-spawned child); any open failure refuses. Used by the
/// daemon's privileged helper; `netd` itself never pins namespaces.
pub fn pin_netns(pid: u32, expected: Option<u64>) -> Option<std::fs::File> {
    if let Some(want) = expected {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Field 22 is the starttime; the comm (field 2) may hold spaces
        // and parens, so split after its closing paren.
        let after_comm = stat.rsplit_once(')')?.1;
        let mut fields = after_comm.split_whitespace();
        // Fields 3..=21 precede the starttime.
        for _ in 3..22 {
            fields.next()?;
        }
        let starttime: u64 = fields.next()?.parse().ok()?;
        if starttime != want {
            eprintln!("netd: refusing netns for pid {pid}: starttime {starttime} != {want}");
            return None;
        }
    }
    match std::fs::File::open(format!("/proc/{pid}/ns/net")) {
        Ok(file) => Some(file),
        Err(error) => {
            eprintln!("netd: cannot open netns for pid {pid}: {error}");
            None
        }
    }
}

/// Enforcing policies by workspace source IP. Values are shared so the
/// per-query lookup clones an `Arc`, never a policy.
pub type PolicyTable = Arc<Mutex<HashMap<IpAddr, Arc<WorkspacePolicy>>>>;

/// Outstanding insertion verdicts, completed by the op thread.
pub type PendingInserts = Arc<Mutex<HashMap<u64, mpsc::SyncSender<bool>>>>;

/// Resolver observations per workspace and name: addresses `netd`
/// admitted into T1 with their expiry. Feeds the SNI/IP consistency
/// check: an SNI whose observed addresses exclude the connection's
/// destination is a spoof candidate. Keyed per name (normalized), not
/// per workspace alone: sharing observations across names would let
/// any granted address satisfy any SNI.
#[derive(Debug, Default)]
pub struct ObservedTable {
    inner: Mutex<HashMap<(IpAddr, String, IpAddr), u64>>,
}

/// Bound before an opportunistic prune; the map only grows with admitted
/// answers, so this is several orders past any legitimate workspace.
const OBSERVED_PRUNE_LEN: usize = 131_072;

impl ObservedTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0)
    }

    /// Record `addrs` as observed for `name` at `workspace` for
    /// `ttl_secs`. The name arrives normalized from the query path.
    pub fn note(&self, workspace: IpAddr, name: &str, addrs: &[IpAddr], ttl_secs: u64) {
        let deadline = Self::now_secs().saturating_add(ttl_secs);
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if guard.len() > OBSERVED_PRUNE_LEN {
            let now = Self::now_secs();
            guard.retain(|_, expires| *expires > now);
        }
        for addr in addrs {
            guard.insert((workspace, name.to_string(), *addr), deadline);
        }
    }

    /// Whether `addr` was observed for `name` at `workspace` and is
    /// unexpired. The name must be normalized, as noted.
    pub fn contains(&self, workspace: IpAddr, name: &str, addr: IpAddr) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        guard
            .get(&(workspace, name.to_string(), addr))
            .is_some_and(|expires| *expires > Self::now_secs())
    }
}

/// Complete one insertion request from the op thread. Unknown ids are late
/// duplicates after a timeout: harmless, dropped.
pub fn complete_insert(pending: &PendingInserts, id: u64, admitted: bool) {
    let sender = pending
        .lock()
        .map(|mut guard| guard.remove(&id))
        .unwrap_or(None);
    if let Some(sender) = sender {
        let _ = sender.try_send(admitted);
    }
}

/// The daemon round-trip for T1 set insertions.
///
/// Each request carries a unique id multiplexed over the single control
/// connection; the op thread routes insertion verdicts back through
/// [`complete_insert`]. Timeout or a dead control channel reads as
/// refusal: the caller fails the resolution closed.
#[derive(Clone)]
pub struct InsertClient {
    writer: Arc<Mutex<UnixStream>>,
    pending: PendingInserts,
    next_id: Arc<AtomicU64>,
}

impl InsertClient {
    pub fn new(writer: Arc<Mutex<UnixStream>>, pending: PendingInserts) -> Self {
        Self {
            writer,
            pending,
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Ask the daemon to admit `addrs` for `name` for `ttl_secs`. Returns
    /// whether the daemon admitted them (never errors: every failure mode
    /// is a refusal, and the caller fails closed).
    pub fn request(
        &self,
        workspace_ip: IpAddr,
        generation: u64,
        name: &str,
        rule: Option<&str>,
        addrs: &[IpAddr],
        ttl_secs: u64,
    ) -> bool {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv) = mpsc::sync_channel(1);
        if self
            .pending
            .lock()
            .map(|mut guard| guard.insert(id, send))
            .is_err()
        {
            return false;
        }
        let message = NetdToDaemon::InsertAddrs {
            id,
            workspace_ip,
            generation,
            name: name.to_string(),
            rule: rule.map(str::to_string),
            addrs: addrs.to_vec(),
            ttl_secs,
        };
        let sent = self
            .writer
            .lock()
            .map(|mut writer| send_line(&mut writer, &message).is_ok())
            .unwrap_or(false);
        if !sent {
            complete_insert(&self.pending, id, false);
            return false;
        }
        let admitted = recv.recv_timeout(INSERT_TIMEOUT).unwrap_or(false);
        complete_insert(&self.pending, id, false);
        admitted
    }

    /// Ask the daemon to feed DoH endpoint `addrs` into the workspace's
    /// T1 doh sets. Same round-trip as [`InsertClient::request`]: only an
    /// admitting verdict lets the answer relay, so an endpoint whose
    /// addresses missed the doh sets never resolves into a bypass.
    pub fn request_doh(
        &self,
        workspace_ip: IpAddr,
        generation: u64,
        name: &str,
        addrs: &[IpAddr],
        ttl_secs: u64,
    ) -> bool {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv) = mpsc::sync_channel(1);
        if self
            .pending
            .lock()
            .map(|mut guard| guard.insert(id, send))
            .is_err()
        {
            return false;
        }
        let message = NetdToDaemon::InsertDoh {
            id,
            workspace_ip,
            generation,
            name: name.to_string(),
            addrs: addrs.to_vec(),
            ttl_secs,
        };
        let sent = self
            .writer
            .lock()
            .map(|mut writer| send_line(&mut writer, &message).is_ok())
            .unwrap_or(false);
        if !sent {
            complete_insert(&self.pending, id, false);
            return false;
        }
        let admitted = recv.recv_timeout(INSERT_TIMEOUT).unwrap_or(false);
        complete_insert(&self.pending, id, false);
        admitted
    }
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct CacheKey {
    workspace: IpAddr,
    generation: u64,
    name: String,
    qtype: u16,
}

struct CacheEntry {
    response: Vec<u8>,
    answers: Vec<String>,
    expires: Instant,
}

struct CacheInner {
    map: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>,
}

/// Bounded answer cache. Keys carry the workspace IP and the policy
/// generation, so neither a policy change nor a second workspace can read
/// another policy's answers. Stored responses are templates: each serve
/// rewrites the query id for the waiting querier.
pub struct DnsCache {
    inner: Mutex<CacheInner>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn get(&self, key: &CacheKey) -> Option<(Vec<u8>, Vec<String>)> {
        let mut inner = self.inner.lock().ok()?;
        let entry = inner.map.get(key)?;
        if entry.expires <= Instant::now() {
            inner.map.remove(key);
            return None;
        }
        Some((entry.response.clone(), entry.answers.clone()))
    }

    fn put(&self, key: CacheKey, response: Vec<u8>, answers: Vec<String>, ttl_secs: u64) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        if inner.map.len() >= CACHE_CAP && !inner.map.contains_key(&key) {
            let now = Instant::now();
            inner.map.retain(|_, entry| entry.expires > now);
            let CacheInner { map, order } = &mut *inner;
            order.retain(|key| map.contains_key(key));
            while map.len() >= CACHE_CAP {
                let Some(oldest) = order.pop_front() else {
                    break;
                };
                map.remove(&oldest);
            }
        }
        // Dedupe: re-putting an existing key must not grow the order
        // queue (or it leaks one entry per refresh, forever).
        if !inner.map.contains_key(&key) {
            inner.order.push_back(key.clone());
        }
        inner.map.insert(
            key,
            CacheEntry {
                response,
                answers,
                expires: Instant::now() + Duration::from_secs(ttl_secs.max(1)),
            },
        );
    }

    /// Drop every entry for `workspace`, across generations. A policy
    /// install re-renders the kernel ruleset (destroying pins), so
    /// serving a cached answer past it would relay without
    /// re-inserting — and same-generation reinstalls share cache keys.
    /// Called on every install and removal.
    pub(crate) fn evict_workspace(&self, workspace: IpAddr) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.map.retain(|key, _| key.workspace != workspace);
        inner.order.retain(|key| key.workspace != workspace);
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

type FlightKey = CacheKey;

struct Flight {
    state: Mutex<Option<Option<Vec<u8>>>>,
    cv: Condvar,
}

/// In-flight deduplication: identical concurrent queries share one
/// upstream round-trip. The leader runs the full pipeline (forward,
/// post-process, insert, cache); followers wait for the final bytes and
/// rewrite the query id. A follower that times out queries itself rather
/// than hanging on a stuck leader.
pub struct InFlight {
    map: Mutex<HashMap<FlightKey, Arc<Flight>>>,
}

impl InFlight {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Join the flight for `key`: `None` means lead it, `Some` means follow.
    fn join(&self, key: &FlightKey) -> Option<Arc<Flight>> {
        let mut map = self.map.lock().ok()?;
        if let Some(flight) = map.get(key) {
            return Some(Arc::clone(flight));
        }
        let flight = Arc::new(Flight {
            state: Mutex::new(None),
            cv: Condvar::new(),
        });
        map.insert(key.clone(), Arc::clone(&flight));
        None
    }

    /// Land a flight: wake followers with the final bytes (`None` on
    /// failure, in which case followers query themselves).
    fn land(&self, key: &FlightKey, response: Option<Vec<u8>>) {
        let flight = self.map.lock().ok().and_then(|mut map| map.remove(key));
        if let Some(flight) = flight {
            if let Ok(mut state) = flight.state.lock() {
                *state = Some(response);
            }
            flight.cv.notify_all();
        }
    }
}

impl Default for InFlight {
    fn default() -> Self {
        Self::new()
    }
}

/// Policy-enforcing DNS evaluation for workspaces with a pushed policy.
#[derive(Clone)]
pub struct Enforcer {
    policies: PolicyTable,
    inserts: InsertClient,
    cache: Arc<DnsCache>,
    flights: Arc<InFlight>,
    records: mpsc::SyncSender<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
    observed: Arc<ObservedTable>,
    snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
}

impl Enforcer {
    pub fn new(
        policies: PolicyTable,
        inserts: InsertClient,
        records: mpsc::SyncSender<DecisionRecord>,
        stats: Arc<Mutex<ForwarderStats>>,
        observed: Arc<ObservedTable>,
        snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    ) -> Self {
        Self {
            policies,
            inserts,
            cache: Arc::new(DnsCache::new()),
            flights: Arc::new(InFlight::new()),
            records,
            stats,
            observed,
            snapshots,
        }
    }

    fn lists(&self) -> &enclave_netpolicy::lists::SnapshotStore {
        &self.snapshots
    }

    /// The answer cache, so policy installs can evict the workspace
    /// they re-render for.
    pub(crate) fn cache_handle(&self) -> Arc<DnsCache> {
        Arc::clone(&self.cache)
    }

    /// The enforcing policy for a querier, if the daemon pushed one.
    pub fn policy_for(&self, querier: &IpAddr) -> Option<Arc<WorkspacePolicy>> {
        self.policies.lock().ok()?.get(querier).cloned()
    }

    /// Evaluate one query under `policy`. `None` means drop it (malformed,
    /// or the packet is not a query at all).
    pub fn handle(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        upstreams: &[SocketAddr],
        policy: &Arc<WorkspacePolicy>,
    ) -> Option<Vec<u8>> {
        let query = dns_wire::parse_query(packet)?;
        if dns_wire::question_count(packet) != Some(1) {
            return dns_wire::formerr_response(packet);
        }
        let name = match normalize_name(&query.name) {
            Ok(name) => name,
            Err(_) => {
                return self.answer_invalid_name(packet, peer, transport, &query.name, policy)
            }
        };
        if query.qtype == dns_wire::RTYPE_AAAA && !policy.ipv6_egress {
            return self.answer_suppressed_aaaa(packet, peer, transport, &name, policy);
        }
        // EDNS queries bypass the cache and flights: a cached template has
        // no OPT record to echo, and sharing one across buffer sizes would
        // answer some queriers with bytes their buffer did not allow.
        if has_additional(packet) {
            return self.resolve(
                packet, peer, transport, upstreams, policy, &query, &name, None,
            );
        }
        let key = CacheKey {
            workspace: peer.ip(),
            generation: policy.generation,
            name: name.as_str().to_string(),
            qtype: query.qtype,
        };
        if let Some((template, answers)) = self.cache.get(&key) {
            self.bump(|stats| stats.cache_hits += 1);
            let decision = self.decide_name(policy, &name);
            let response = with_id(&template, query.id);
            self.emit_cached(policy, peer, transport, &query, &name, &decision, answers);
            return Some(response);
        }
        if let Some(flight) = self.flights.join(&key) {
            let waited = Instant::now();
            if let Some(landed) = wait_flight(&flight) {
                self.bump(|stats| stats.cache_hits += 1);
                let decision = self.decide_name(policy, &name);
                let waited_ms = waited.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                self.emit_followed(
                    policy,
                    peer,
                    transport,
                    &query,
                    &name,
                    &decision,
                    landed_answers(&landed),
                    Some(waited_ms),
                );
                return Some(with_id(&landed, query.id));
            }
            return self.resolve(
                packet, peer, transport, upstreams, policy, &query, &name, None,
            );
        }
        let response = self.resolve(
            packet,
            peer,
            transport,
            upstreams,
            policy,
            &query,
            &name,
            Some(&key),
        );
        self.flights.land(&key, response.clone());
        response
    }

    /// The full pipeline for one query: decide, forward, post-process,
    /// insert, cache. `cache_key` stores the final answer on success.
    #[allow(clippy::too_many_arguments)]
    fn resolve(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        upstreams: &[SocketAddr],
        policy: &Arc<WorkspacePolicy>,
        query: &dns_wire::Query,
        name: &NormalizedName,
        cache_key: Option<&CacheKey>,
    ) -> Option<Vec<u8>> {
        let decision = self.decide_name(policy, name);
        if decision.verdict == Verdict::Deny
            && enforce_deny(policy.compiled.policy.mode, decision.reason)
        {
            return self.answer_denied(packet, peer, transport, query, name, policy, &decision);
        }
        let would_deny = decision.verdict == Verdict::Deny;
        let started = Instant::now();
        let selected = select_upstreams(&policy.compiled.policy.dns.upstream, upstreams);
        let mut upstream_answer = None;
        let mut used = selected.first().copied();
        for upstream in &selected {
            let attempt = match transport {
                Protocol::Tcp => forward_tcp(packet, *upstream),
                _ => forward_udp(packet, *upstream),
            };
            if attempt.is_some() {
                used = Some(*upstream);
                upstream_answer = attempt;
                break;
            }
        }
        let Some(answer) = upstream_answer else {
            self.bump(|stats| stats.upstream_errors += 1);
            let response = dns_wire::server_failure(packet)?;
            self.emit(
                policy,
                peer,
                transport,
                query,
                name,
                &decision,
                soft_verdict(would_deny),
                Vec::new(),
                used,
                Some(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64),
            );
            return Some(response);
        };
        self.post_process(
            packet, peer, transport, policy, query, name, &decision, would_deny, answer, used,
            started, cache_key,
        )
    }

    /// Check an upstream answer and either relay it (after insertion) or
    /// fail it closed. Every exit emits exactly one record.
    #[allow(clippy::too_many_arguments)]
    fn post_process(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        policy: &Arc<WorkspacePolicy>,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        would_deny: bool,
        answer: Vec<u8>,
        used: Option<SocketAddr>,
        started: Instant,
        cache_key: Option<&CacheKey>,
    ) -> Option<Vec<u8>> {
        let elapsed_ms = Some(started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
        let Some(records) = dns_wire::parse_answers(&answer) else {
            self.bump(|stats| stats.upstream_errors += 1);
            let response = dns_wire::server_failure(packet)?;
            self.emit(
                policy,
                peer,
                transport,
                query,
                name,
                decision,
                soft_verdict(would_deny),
                Vec::new(),
                used,
                elapsed_ms,
            );
            return Some(response);
        };
        let mut would_deny = would_deny;
        if let Some((rule_id, layer, reason)) = self.scan_cname_chain(policy, name, &records) {
            if enforce_deny(policy.compiled.policy.mode, reason) {
                return self.answer_chain_denied(
                    packet,
                    peer,
                    transport,
                    query,
                    name,
                    policy,
                    (rule_id, layer, reason),
                    used,
                    elapsed_ms,
                );
            }
            would_deny = true;
        }
        let mut addrs = answer_addresses(&records);
        addrs.extend(https_hint_addresses(&records));
        addrs.sort();
        addrs.dedup();
        // Without v6 egress, T1 drops every v6 packet early: collapse,
        // insertion, and observation must not see addresses the packet
        // path can never carry, or unusable answers burn set capacity
        // and collapse relays that are safe over v4.
        if !policy.ipv6_egress {
            addrs.retain(|addr| addr.is_ipv4());
        }
        for addr in &addrs {
            // Unusable answers always drop. Private answers drop
            // unless blocking is disabled or a rule explicitly lists
            // the CIDR for this name (the rebinding exception).
            let blocked = dns_wire::is_unusable_answer_ip(addr)
                || (policy.compiled.policy.dns.block_private_answers
                    && dns_wire::is_private_answer_ip(addr)
                    && !rebinding_excepted(&policy.compiled.policy, name, *addr));
            if blocked {
                self.bump(|stats| stats.denied_rebinding += 1);
                let response = dns_wire::server_failure(packet)?;
                self.emit_reason(
                    policy,
                    peer,
                    transport,
                    query.qtype,
                    name.as_str(),
                    RecordVerdict::Deny,
                    Reason::RebindingBlocked,
                    "builtin:rebinding".to_string(),
                    None,
                    Vec::new(),
                    used,
                    elapsed_ms,
                );
                return Some(response);
            }
        }
        // Answer-time collapse: the name decision may have granted through
        // matchers it could not evaluate yet (CIDRs, URLs). Re-run it with
        // each answer address known; the first address that stops granting
        // collapses the relay before anything inserts or caches. Soft modes
        // record the collapse as would_deny and relay, like a name deny.
        // When collapse stands, re-attribute to what actually decided with
        // the address known: the provisional terminal may name a rule that
        // only granted through unknowns, while a list (or another rule)
        // decided. Insertion sets and the record must name the decider.
        // Multi-answer replies share the first address's attribution;
        // collapse already proved every address allows. The owned copy
        // below is what insertion and the record attribute to.
        let mut owned = (*decision).clone();
        if owned.verdict == Verdict::Allow {
            let prototype = RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(name.clone()),
                url: None,
                method: None,
                host_local_allowed: policy.host_local_allowed,
            };
            if let Some(collapsed) =
                collapse_with_answers(&policy.compiled.policy, &prototype, &addrs, self.lists())
            {
                if enforce_deny(policy.compiled.policy.mode, collapsed.reason) {
                    return self
                        .answer_denied(packet, peer, transport, query, name, policy, &collapsed);
                }
                would_deny = true;
            } else if let Some(first) = addrs.first() {
                let mut full = prototype.clone();
                full.dst_ip = Some(*first);
                owned = decide(&policy.compiled.policy, &full, self.lists());
            }
        }
        let dns = &policy.compiled.policy.dns;
        let min = u32::try_from(dns.effective_min_ttl()).unwrap_or(u32::MAX);
        let max = u32::try_from(dns.effective_max_ttl()).unwrap_or(u32::MAX);
        let effective = effective_ttl(&records, &answer, min, max);
        let mut relayed = dns_wire::clamp_answer_ttls(&answer, min, max)?;
        if policy.compiled.policy.dns.strip_ech {
            if let Some((stripped, did)) = dns_wire::strip_ech(&relayed) {
                if did {
                    self.bump(|stats| stats.ech_stripped += 1);
                }
                relayed = stripped;
            }
        }
        // Monitor and learn observe without T1 consumers: their rulesets
        // define no per-rule sets, so inserting would only fail closed on
        // missing sets and break the observation the mode exists for.
        if !addrs.is_empty() && policy.compiled.policy.mode == Mode::Enforce {
            // The default admits without a rule; anything else carries
            // the terminal rule's id. The discriminator is the reason, so
            // a user rule literally named "default" still maps by id.
            let rule = (owned.reason != Reason::Default).then_some(owned.terminal.rule_id.as_str());
            let admitted = self.inserts.request(
                peer.ip(),
                policy.generation,
                name.as_str(),
                rule,
                &addrs,
                effective + SET_GRACE_SECS,
            );
            if !admitted {
                self.bump(|stats| stats.insert_refused += 1);
                let response = dns_wire::server_failure(packet)?;
                self.emit_reason(
                    policy,
                    peer,
                    transport,
                    query.qtype,
                    name.as_str(),
                    RecordVerdict::Deny,
                    Reason::Capacity,
                    owned.terminal.rule_id.clone(),
                    owned.terminal.layer,
                    Vec::new(),
                    used,
                    elapsed_ms,
                );
                return Some(response);
            }
            // Admitted answers are resolver observations for the SNI/IP
            // consistency check, with the same lifetime as the T1 entry.
            self.observed
                .note(peer.ip(), name.as_str(), &addrs, effective + SET_GRACE_SECS);
            // DoH endpoints feed the doh sets on top of whatever the
            // policy admitted: protocol drops keep precedence over
            // portless allows, so a refused feed fails the answer
            // closed rather than resolving into a bypass.
            if let Some(doh) = policy.doh.as_deref() {
                if self.doh_endpoint(doh, policy.host_local_allowed, name, &records) {
                    let fed = self.inserts.request_doh(
                        peer.ip(),
                        policy.generation,
                        name.as_str(),
                        &addrs,
                        effective + SET_GRACE_SECS,
                    );
                    if !fed {
                        self.bump(|stats| stats.insert_refused += 1);
                        let response = dns_wire::server_failure(packet)?;
                        self.emit_reason(
                            policy,
                            peer,
                            transport,
                            query.qtype,
                            name.as_str(),
                            RecordVerdict::Deny,
                            Reason::Capacity,
                            "doh-feed".to_string(),
                            None,
                            Vec::new(),
                            used,
                            elapsed_ms,
                        );
                        return Some(response);
                    }
                }
            }
        }
        let answer_strings: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        if let Some(key) = cache_key {
            self.cache.put(
                key.clone(),
                relayed.clone(),
                answer_strings.clone(),
                effective,
            );
        }
        self.emit(
            policy,
            peer,
            transport,
            query,
            name,
            &owned,
            soft_verdict(would_deny),
            answer_strings,
            used,
            elapsed_ms,
        );
        Some(relayed)
    }

    /// Whether the queried name or any CNAME target in the answer
    /// matches the built-in DoH reference. Scanning the chain closes
    /// CNAME-cloaked endpoints (an allow for the queried name must not
    /// smuggle a DoH endpoint's addresses past the doh sets).
    fn doh_endpoint(
        &self,
        reference: &str,
        host_local_allowed: bool,
        name: &NormalizedName,
        records: &[dns_wire::AnswerRecord],
    ) -> bool {
        let mut candidates = vec![name.clone()];
        for record in records {
            if let Some(target) = record.cname_target.as_deref() {
                if let Ok(parsed) = normalize_name(target) {
                    candidates.push(parsed);
                }
            }
        }
        let lists = self.lists();
        candidates.iter().any(|candidate| {
            let ctx = RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(candidate.clone()),
                url: None,
                method: None,
                host_local_allowed,
            };
            matches!(
                lists.matches(reference, &ctx, &[], Action::Deny),
                Match3::Yes
            )
        })
    }

    fn decide_name(&self, policy: &WorkspacePolicy, name: &NormalizedName) -> Decision {
        decide(
            &policy.compiled.policy,
            &RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(name.clone()),
                url: None,
                method: None,
                host_local_allowed: policy.host_local_allowed,
            },
            self.lists(),
        )
    }

    /// Scan the CNAME chain starting at the queried name. Returns the
    /// denying rule attribution when the chain fails the policy's CNAME
    /// mode: chain-aware scans deny rules and lists only (CDN targets need
    /// no separate allow); strict requires every member to be allowed.
    fn scan_cname_chain(
        &self,
        policy: &WorkspacePolicy,
        name: &NormalizedName,
        records: &[dns_wire::AnswerRecord],
    ) -> Option<(String, Option<enclave_netpolicy::policy::Layer>, Reason)> {
        let mut current = name.as_str().to_string();
        for _ in 0..MAX_CNAME_HOPS {
            // Chain ends: every member scanned, nothing denied.
            let next = records
                .iter()
                .find(|record| record.rtype == dns_wire::RTYPE_CNAME && record.owner == current)
                .and_then(|record| record.cname_target.clone())?;
            let Ok(target) = normalize_name(&next) else {
                return Some(("builtin:invalid-name".to_string(), None, Reason::Builtin));
            };
            let ctx = RequestCtx {
                tier: Tier::T2,
                protocol: None,
                dst_ip: None,
                dst_port: None,
                name: Some(target),
                url: None,
                method: None,
                host_local_allowed: policy.host_local_allowed,
            };
            match policy.compiled.policy.dns.cname {
                CnameMode::ChainAware => {
                    if let Some((id, layer)) =
                        matches_deny(&policy.compiled.policy, &ctx, self.lists())
                    {
                        let reason = if id.starts_with("list:") {
                            Reason::List
                        } else {
                            Reason::Rule
                        };
                        return Some((id, Some(layer), reason));
                    }
                }
                CnameMode::Strict => {
                    let decision = decide(&policy.compiled.policy, &ctx, self.lists());
                    if decision.verdict != Verdict::Allow {
                        return Some((
                            decision.terminal.rule_id,
                            decision.terminal.layer,
                            decision.reason,
                        ));
                    }
                }
            }
            current = next;
        }
        // Hop budget spent: if the chain continues past it, members
        // went unscanned, so fail closed rather than admit blind.
        let truncated = records
            .iter()
            .any(|record| record.rtype == dns_wire::RTYPE_CNAME && record.owner == current);
        if truncated {
            return Some((
                "builtin:cname-chain-too-long".to_string(),
                None,
                Reason::Builtin,
            ));
        }
        None
    }

    /// A name that cannot normalize is denied in every mode: it matches no
    /// pattern, so no rule can have admitted it knowingly.
    fn answer_invalid_name(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        raw: &str,
        policy: &WorkspacePolicy,
    ) -> Option<Vec<u8>> {
        self.bump(|stats| stats.denied_policy += 1);
        let query = dns_wire::parse_query(packet)?;
        let response = deny_response(packet, &policy.compiled.policy.dns)?;
        self.emit_reason(
            policy,
            peer,
            transport,
            query.qtype,
            raw,
            RecordVerdict::Deny,
            Reason::Builtin,
            "builtin:invalid-name".to_string(),
            None,
            Vec::new(),
            None,
            None,
        );
        Some(response)
    }

    /// A denied name answers per `on_deny`. Reached only for hard denies;
    /// monitor and learn modes reroute soft denies through the allow path.
    #[allow(clippy::too_many_arguments)]
    fn answer_denied(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        policy: &WorkspacePolicy,
        decision: &Decision,
    ) -> Option<Vec<u8>> {
        self.bump(|stats| stats.denied_policy += 1);
        let response = deny_response(packet, &policy.compiled.policy.dns)?;
        self.emit(
            policy,
            peer,
            transport,
            query,
            name,
            decision,
            RecordVerdict::Deny,
            Vec::new(),
            None,
            None,
        );
        Some(response)
    }

    /// A CNAME chain that fails the policy answers like a denied name, and
    /// attributes the chain member's rule rather than the queried name's.
    #[allow(clippy::too_many_arguments)]
    fn answer_chain_denied(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        policy: &WorkspacePolicy,
        denied: (String, Option<enclave_netpolicy::policy::Layer>, Reason),
        used: Option<SocketAddr>,
        elapsed_ms: Option<u64>,
    ) -> Option<Vec<u8>> {
        self.bump(|stats| stats.denied_policy += 1);
        let (rule_id, layer, reason) = denied;
        let response = deny_response(packet, &policy.compiled.policy.dns)?;
        self.emit_reason(
            policy,
            peer,
            transport,
            query.qtype,
            name.as_str(),
            RecordVerdict::Deny,
            reason,
            rule_id,
            layer,
            Vec::new(),
            used,
            elapsed_ms,
        );
        Some(response)
    }

    /// AAAA queries for workspaces without IPv6 egress answer empty
    /// NOERROR: the name is allowed, the family is unusable, and the client
    /// falls back to A without delay.
    fn answer_suppressed_aaaa(
        &self,
        packet: &[u8],
        peer: SocketAddr,
        transport: Protocol,
        name: &NormalizedName,
        policy: &WorkspacePolicy,
    ) -> Option<Vec<u8>> {
        let query = dns_wire::parse_query(packet)?;
        let decision = self.decide_name(policy, name);
        let response = dns_wire::empty_noerror(packet)?;
        let verdict = match decision.verdict {
            Verdict::Deny if enforce_deny(policy.compiled.policy.mode, decision.reason) => {
                return self
                    .answer_denied(packet, peer, transport, &query, name, policy, &decision);
            }
            Verdict::Deny => RecordVerdict::WouldDeny,
            Verdict::Allow => RecordVerdict::Allow,
        };
        self.emit(
            policy,
            peer,
            transport,
            &query,
            name,
            &decision,
            verdict,
            Vec::new(),
            None,
            None,
        );
        Some(response)
    }

    /// Emit a record for a decision carried through from `decide`.
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        verdict: RecordVerdict,
        answers: Vec<String>,
        used: Option<SocketAddr>,
        upstream_ms: Option<u64>,
    ) {
        self.emit_reason(
            policy,
            peer,
            transport,
            query.qtype,
            name.as_str(),
            verdict,
            decision.reason,
            decision.terminal.rule_id.clone(),
            decision.terminal.layer,
            answers,
            used,
            upstream_ms,
        );
    }

    /// Emit a record for a follower served from a landed flight. The
    /// decision is re-evaluated (cheap) so the record carries this query's
    /// attribution rather than the leader's.
    #[allow(clippy::too_many_arguments)]
    fn emit_followed(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        answers: Vec<String>,
        waited_ms: Option<u64>,
    ) {
        let verdict = match decision.verdict {
            Verdict::Allow => RecordVerdict::Allow,
            Verdict::Deny if enforce_deny(policy.compiled.policy.mode, decision.reason) => {
                RecordVerdict::Deny
            }
            Verdict::Deny => RecordVerdict::WouldDeny,
        };
        self.emit(
            policy, peer, transport, query, name, decision, verdict, answers, None, waited_ms,
        );
    }

    /// Emit a record for a cached answer. Denies are never cached, so a
    /// deny decision here is always a soft monitor/learn `would_deny`.
    #[allow(clippy::too_many_arguments)]
    fn emit_cached(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        query: &dns_wire::Query,
        name: &NormalizedName,
        decision: &Decision,
        answers: Vec<String>,
    ) {
        let verdict = match decision.verdict {
            Verdict::Allow => RecordVerdict::Allow,
            Verdict::Deny => RecordVerdict::WouldDeny,
        };
        self.emit(
            policy, peer, transport, query, name, decision, verdict, answers, None, None,
        );
    }

    /// Emit a record with explicit attribution, for post-decision failures
    /// (rebinding, capacity) whose reason is not the name's decision.
    #[allow(clippy::too_many_arguments)]
    fn emit_reason(
        &self,
        policy: &WorkspacePolicy,
        peer: SocketAddr,
        transport: Protocol,
        qtype: u16,
        name: &str,
        verdict: RecordVerdict,
        reason: Reason,
        rule_id: String,
        layer: Option<enclave_netpolicy::policy::Layer>,
        answers: Vec<String>,
        used: Option<SocketAddr>,
        upstream_ms: Option<u64>,
    ) {
        let record = DecisionRecord {
            seq: None,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            project: None,
            sandbox: None,
            workspace: None,
            tier: Tier::T2,
            verdict,
            mode: policy.compiled.policy.mode,
            reason,
            rule_id: Some(rule_id),
            layer,
            list: None,
            protocol: Some(transport),
            dst_ip: used.map(|upstream| upstream.ip()),
            dst_port: used.map(|upstream| upstream.port()),
            name: Some(name.to_string()),
            qtype: Some(qtype),
            answers,
            client_ip: Some(peer.ip()),
            upstream_ms,
            url: None,
            method: None,
            bytes_out: None,
            bytes_in: None,
            duration_ms: None,
            policy_generation: Some(policy.generation),
            operation_id: None,
        };
        if self.records.try_send(record).is_err() {
            self.bump(|stats| stats.records_dropped += 1);
        }
    }

    fn bump(&self, update: impl FnOnce(&mut ForwarderStats)) {
        if let Ok(mut stats) = self.stats.lock() {
            update(&mut stats);
        }
    }
}

/// Whether a deny with `reason` is enforced under `mode`. Monitor and
/// learn allow everything except hardcoded protections, logging the rest
/// as `would_deny`.
fn enforce_deny(mode: Mode, reason: Reason) -> bool {
    mode == Mode::Enforce || reason == Reason::Builtin
}

/// The record verdict for a relayed answer: `would_deny` when a soft
/// (monitor/learn) deny was overridden on the name or the chain.
fn soft_verdict(would_deny: bool) -> RecordVerdict {
    if would_deny {
        RecordVerdict::WouldDeny
    } else {
        RecordVerdict::Allow
    }
}

/// Addresses a follower reports: re-read from the landed bytes so the
/// record matches what the follower was actually sent.
fn landed_answers(landed: &[u8]) -> Vec<String> {
    let mut answers = Vec::new();
    if let Some(records) = dns_wire::parse_answers(landed) {
        answers.extend(answer_addresses(&records).iter().map(ToString::to_string));
        answers.extend(
            https_hint_addresses(&records)
                .iter()
                .map(ToString::to_string),
        );
    }
    answers
}

/// Answer a denied name per the policy's `on_deny`. Sinkhole answers
/// the effective address (explicit, else the proxy-served default);
/// family mismatches answer empty at the wire layer.
fn deny_response(packet: &[u8], dns: &enclave_netpolicy::policy::DnsPolicy) -> Option<Vec<u8>> {
    match dns.on_deny {
        OnDeny::Nxdomain => dns_wire::nxdomain_response(packet),
        OnDeny::Refused => dns_wire::refused_response(packet),
        OnDeny::Sinkhole => dns_wire::sinkhole_response(packet, dns.effective_sinkhole()),
    }
}

/// Whether the packet carries an additional section (EDNS OPT lives here).
fn has_additional(packet: &[u8]) -> bool {
    packet.len() >= 12 && u16::from_be_bytes([packet[10], packet[11]]) > 0
}

/// Rewrite the query id of a shared response template for one waiter.
fn with_id(template: &[u8], id: u16) -> Vec<u8> {
    let mut response = template.to_vec();
    if response.len() >= 2 {
        response[0..2].copy_from_slice(&id.to_be_bytes());
    }
    response
}

/// Wait for a flight to land. `None` means the leader failed or the wait
/// timed out, and the caller queries itself.
fn wait_flight(flight: &Flight) -> Option<Vec<u8>> {
    let mut state = flight.state.lock().ok()?;
    let deadline = Instant::now() + FLIGHT_WAIT;
    loop {
        if let Some(landed) = state.clone() {
            return landed;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let (guard, _) = flight
            .cv
            .wait_timeout(state, deadline - now)
            .unwrap_or_else(|poison| poison.into_inner());
        state = guard;
    }
}

/// Upstream resolvers for one query: the policy's explicit list wins,
/// otherwise the forwarder's host-derived defaults.
fn select_upstreams(policy: &[IpAddr], defaults: &[SocketAddr]) -> Vec<SocketAddr> {
    if policy.is_empty() {
        return defaults.to_vec();
    }
    policy
        .iter()
        .map(|ip| SocketAddr::new(*ip, DNS_PORT))
        .collect()
}

/// A and AAAA addresses across the answer section.
fn answer_addresses(records: &[dns_wire::AnswerRecord]) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for record in records {
        match record.rtype {
            dns_wire::RTYPE_A if record.rdata.len() == 4 => {
                addrs.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    record.rdata[0],
                    record.rdata[1],
                    record.rdata[2],
                    record.rdata[3],
                )));
            }
            dns_wire::RTYPE_AAAA if record.rdata.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&record.rdata);
                addrs.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
            _ => {}
        }
    }
    addrs
}

/// Address hints across the answer section's HTTPS/SVCB records.
fn https_hint_addresses(records: &[dns_wire::AnswerRecord]) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    for record in records {
        if let Some(hints) = record.https.as_ref() {
            addrs.extend(hints.v4.iter().map(|ip| IpAddr::V4(*ip)));
            addrs.extend(hints.v6.iter().map(|ip| IpAddr::V6(*ip)));
        }
    }
    addrs
}

/// The effective TTL of an answer: the tightest clamped answer TTL, or
/// the clamped SOA minimum for answers without records. Bounds come
/// from the workspace DNS policy (defaults 30/3600s).
fn effective_ttl(records: &[dns_wire::AnswerRecord], answer: &[u8], min: u32, max: u32) -> u64 {
    if records.is_empty() {
        let negative = dns_wire::soa_minimum(answer).unwrap_or(NEGATIVE_DEFAULT_SECS as u32);
        return u64::from(negative.clamp(min, max));
    }
    records
        .iter()
        .map(|record| u64::from(record.ttl.clamp(min, max)))
        .min()
        .unwrap_or(u64::from(min))
}

/// Whether `addr` in an answer for `name` is covered by an allow rule
/// that explicitly lists its CIDR: the rebinding exception. URL rules
/// cannot except (their conditions are unevaluated at T2), and list
/// contents are not consulted here, only static rules.
fn rebinding_excepted(
    policy: &enclave_netpolicy::policy::Policy,
    name: &NormalizedName,
    addr: IpAddr,
) -> bool {
    policy.layers.values().any(|layer| {
        layer.rules.iter().any(|rule| {
            rule.action == Action::Allow
                && rule.urls.is_empty()
                && rule.cidrs.iter().any(|cidr| cidr.contains(addr))
                && (rule.domains.is_empty()
                    || rule.domains.iter().any(|pattern| pattern.matches(name)))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;
    use std::io::BufReader;
    use std::net::UdpSocket;

    use enclave_netpolicy::compiler::{compile, RawPolicyBundle};
    use enclave_netpolicy::policy::{
        AdminFlags, DefaultAction, DnsPolicy, Layer, RawIngressPolicy, RawLayerDocument,
    };
    use enclave_netpolicy::rule::RawRule;

    use super::super::control::{read_line, DaemonToNetd};

    const WORKSPACE: &str = "10.200.0.10";

    fn allow_rule(id: &str, domains: &[&str]) -> RawRule {
        RawRule {
            id: Some(id.to_string()),
            action: Action::Allow,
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

    fn deny_rule(id: &str, domains: &[&str]) -> RawRule {
        let mut rule = allow_rule(id, domains);
        rule.action = Action::Deny;
        rule
    }

    fn allow_cidrs(id: &str, domains: &[&str], cidrs: &[&str]) -> RawRule {
        let mut rule = allow_rule(id, domains);
        rule.cidrs = cidrs.iter().map(ToString::to_string).collect();
        rule
    }

    fn bundle(
        mode: Mode,
        default: DefaultAction,
        rules: Vec<RawRule>,
        dns: DnsPolicy,
    ) -> RawPolicyBundle {
        let mut layers = BTreeMap::new();
        layers.insert(
            Layer::Workspace,
            RawLayerDocument {
                default: Some(default),
                rules,
                lists: Vec::new(),
                profiles: Vec::new(),
                ceiling: None,
                ingress: RawIngressPolicy::default(),
            },
        );
        RawPolicyBundle {
            layers,
            mode,
            enforcement: enclave_netpolicy::rule::EnforcementLevel::Ip,
            dns,
            response: enclave_netpolicy::policy::ResponsePolicy::default(),
            quic: enclave_netpolicy::policy::QuicPolicy::default(),
            tls: enclave_netpolicy::policy::TlsPolicy::default(),
        }
    }

    fn workspace_policy(bundle: RawPolicyBundle, generation: u64) -> Arc<WorkspacePolicy> {
        workspace_policy_doh(bundle, generation, None)
    }

    fn workspace_policy_doh(
        bundle: RawPolicyBundle,
        generation: u64,
        doh: Option<String>,
    ) -> Arc<WorkspacePolicy> {
        let compiled = compile(bundle, AdminFlags::default()).expect("test bundle compiles");
        let url_scoped = compiled.policy.url_projection();
        Arc::new(WorkspacePolicy {
            generation,
            workspace_name: "app".to_string(),
            compiled,
            url_scoped,
            ipv6_egress: false,
            host_local_allowed: false,
            doh,
            ca_dir: None,
        })
    }

    fn workspace_policy_v6(bundle: RawPolicyBundle, generation: u64) -> Arc<WorkspacePolicy> {
        let base = workspace_policy(bundle, generation);
        Arc::new(WorkspacePolicy {
            generation: base.generation,
            workspace_name: base.workspace_name.clone(),
            compiled: base.compiled.clone(),
            url_scoped: base.url_scoped.clone(),
            ipv6_egress: true,
            host_local_allowed: base.host_local_allowed,
            doh: base.doh.clone(),
            ca_dir: base.ca_dir.clone(),
        })
    }

    /// A fake daemon: admits or refuses every insertion, recording requests.
    struct FakeDaemon {
        requests: mpsc::Receiver<NetdToDaemon>,
        _thread: std::thread::JoinHandle<()>,
    }

    fn fake_daemon_split(admit_addrs: bool, admit_doh: bool) -> (UnixStream, FakeDaemon) {
        let (client, server) = UnixStream::pair().expect("socketpair");
        let (send, requests) = mpsc::sync_channel(32);
        let thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().expect("clone"));
            let mut writer = server;
            while let Ok(Some(line)) = read_line(&mut reader) {
                let Ok(parsed) = serde_json::from_str::<NetdToDaemon>(&line) else {
                    continue;
                };
                let (id, admit) = match &parsed {
                    NetdToDaemon::InsertAddrs { id, .. } => (*id, admit_addrs),
                    NetdToDaemon::InsertDoh { id, .. } => (*id, admit_doh),
                    _ => continue,
                };
                let _ = send.send(parsed);
                let _ = send_line(
                    &mut writer,
                    &DaemonToNetd::InsertResult {
                        id,
                        admitted: admit,
                        reason: if admit {
                            None
                        } else {
                            Some("test refuses".to_string())
                        },
                    },
                );
            }
        });
        (
            client,
            FakeDaemon {
                requests,
                _thread: thread,
            },
        )
    }

    struct Harness {
        enforcer: Enforcer,
        records: mpsc::Receiver<DecisionRecord>,
        upstream_queries: mpsc::Receiver<Vec<u8>>,
        _upstream: std::thread::JoinHandle<()>,
        daemon: FakeDaemon,
        upstreams: Vec<SocketAddr>,
        policy: Arc<WorkspacePolicy>,
    }

    /// Scripted upstream: answers every query with `answers` appended to
    /// the echoed question, recording what it received.
    fn harness(
        bundle: RawPolicyBundle,
        generation: u64,
        answers: Vec<Vec<u8>>,
        admit: bool,
    ) -> Harness {
        harness_with(bundle, generation, answers, Vec::new(), 0, (admit, admit))
    }

    fn harness_split(
        bundle: RawPolicyBundle,
        generation: u64,
        answers: Vec<Vec<u8>>,
        admit_addrs: bool,
        admit_doh: bool,
    ) -> Harness {
        harness_with(
            bundle,
            generation,
            answers,
            Vec::new(),
            0,
            (admit_addrs, admit_doh),
        )
    }

    fn harness_with(
        bundle: RawPolicyBundle,
        generation: u64,
        answers: Vec<Vec<u8>>,
        authority: Vec<Vec<u8>>,
        rcode: u8,
        admit: (bool, bool),
    ) -> Harness {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind upstream");
        let upstream_addr = socket.local_addr().expect("upstream addr");
        let (query_send, upstream_queries) = mpsc::sync_channel(32);
        let upstream = std::thread::spawn(move || {
            let mut buffer = vec![0u8; 4096];
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
                let _ = query_send.send(buffer[..length].to_vec());
                let mut response = Vec::from(&buffer[..length]);
                response[2] = 0x81;
                response[3] = 0x80 | (rcode & 0x0f);
                response[7] = answers.len() as u8;
                response[9] = authority.len() as u8;
                for record in answers.iter().chain(authority.iter()) {
                    response.extend_from_slice(record);
                }
                let _ = socket.send_to(&response, peer);
            }
        });

        let policy = workspace_policy(bundle, generation);
        let mut table = HashMap::new();
        table.insert(WORKSPACE.parse().unwrap(), Arc::clone(&policy));
        let policies: PolicyTable = Arc::new(Mutex::new(table));
        let (client, daemon) = fake_daemon_split(admit.0, admit.1);
        let pending: PendingInserts = Arc::new(Mutex::new(HashMap::new()));
        // A shim op thread routes the fake daemon's replies into the
        // pending map, the way the real op thread routes InsertResult.
        let pending_route = Arc::clone(&pending);
        let reader = client.try_clone().expect("clone client");
        std::thread::spawn(move || {
            let mut reader = BufReader::new(reader);
            while let Ok(Some(line)) = read_line(&mut reader) {
                if let Ok(DaemonToNetd::InsertResult { id, admitted, .. }) =
                    serde_json::from_str::<DaemonToNetd>(&line)
                {
                    complete_insert(&pending_route, id, admitted);
                }
            }
        });
        let inserts = InsertClient::new(Arc::new(Mutex::new(client)), pending);
        let (records_send, records) = mpsc::sync_channel(32);
        let enforcer = Enforcer::new(
            policies,
            inserts,
            records_send,
            Arc::new(Mutex::new(ForwarderStats::default())),
            Arc::new(ObservedTable::new()),
            Arc::new(enclave_netpolicy::lists::SnapshotStore::new()),
        );
        Harness {
            enforcer,
            records,
            upstream_queries,
            _upstream: upstream,
            daemon,
            upstreams: vec![upstream_addr],
            policy,
        }
    }

    fn query_packet(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
        let mut packet = vec![
            (id >> 8) as u8,
            id as u8,
            0x01,
            0x00,
            0x00,
            0x01,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        packet.extend_from_slice(name);
        packet.extend_from_slice(&[(qtype >> 8) as u8, qtype as u8, 0x00, 0x01]);
        packet
    }

    fn rr(owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut record = Vec::from(owner);
        record.extend_from_slice(&rtype.to_be_bytes());
        record.extend_from_slice(&[0x00, 0x01]);
        record.extend_from_slice(&ttl.to_be_bytes());
        record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        record.extend_from_slice(rdata);
        record
    }

    fn peer() -> SocketAddr {
        format!("{WORKSPACE}:5353").parse().unwrap()
    }

    fn ask(harness: &Harness, id: u16, name: &[u8], qtype: u16) -> Option<Vec<u8>> {
        harness.enforcer.handle(
            &query_packet(id, name, qtype),
            peer(),
            Protocol::Udp,
            &harness.upstreams,
            &harness.policy,
        )
    }

    fn next_record(harness: &Harness) -> DecisionRecord {
        harness
            .records
            .recv_timeout(Duration::from_secs(5))
            .expect("one record")
    }

    fn allowlist_bundle() -> RawPolicyBundle {
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_rule("npm", &["registry.npmjs.org"])],
            DnsPolicy::default(),
        )
    }

    fn a_answer(ip: [u8; 4], ttl: u32) -> Vec<u8> {
        rr(&[0xc0, 0x0c], dns_wire::RTYPE_A, ttl, &ip)
    }

    fn doh_bundle() -> RawPolicyBundle {
        bundle(
            Mode::Enforce,
            DefaultAction::Deny,
            vec![allow_rule("doh", &["dns.google"])],
            DnsPolicy::default(),
        )
    }

    fn install_doh(harness: &Harness) {
        let parsed = enclave_netpolicy::lists::parse::parse(
            enclave_netpolicy::lists::ListFormat::Plain,
            "dns.google\n",
            false,
        )
        .expect("parses");
        let snapshot = enclave_netpolicy::lists::Snapshot::build(&parsed.entries).expect("builds");
        harness
            .enforcer
            .snapshots
            .install("doh-endpoints", "1", snapshot);
    }

    #[test]
    fn doh_endpoint_answers_emit_policy_and_feed_insertions() {
        // An allowed DoH endpoint emits the policy insertion plus a
        // DoH feed insertion; the answer relays when both admit.
        let bundle = doh_bundle();
        let mut fed = harness(bundle.clone(), 1, vec![a_answer([8, 8, 8, 8], 300)], true);
        install_doh(&fed);
        fed.policy = workspace_policy_doh(bundle, 1, Some("doh-endpoints@1".to_string()));
        let response = ask(&fed, 0x2022, b"\x03dns\x06google\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 0);
        let first = fed
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("policy insert");
        assert!(matches!(first, NetdToDaemon::InsertAddrs { .. }));
        let second = fed
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("doh insert");
        match second {
            NetdToDaemon::InsertDoh { name, addrs, .. } => {
                assert_eq!(name, "dns.google");
                assert_eq!(addrs, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);
            }
            other => panic!("expected InsertDoh, got {other:?}"),
        }
    }

    #[test]
    fn refused_doh_feed_fails_the_answer_closed() {
        // The policy admits but the doh feed refuses: the endpoint's
        // addresses missed the doh sets, so the answer must not relay
        // them into a bypass.
        let bundle = doh_bundle();
        let mut fed = harness_split(
            bundle.clone(),
            1,
            vec![a_answer([8, 8, 8, 8], 300)],
            true,
            false,
        );
        install_doh(&fed);
        fed.policy = workspace_policy_doh(bundle, 1, Some("doh-endpoints@1".to_string()));
        let response = ask(&fed, 0x2023, b"\x03dns\x06google\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 2, "SERVFAIL, not a bypass");
        let record = next_record(&fed);
        assert_eq!(record.rule_id.as_deref(), Some("doh-feed"));
    }

    #[test]
    fn answer_time_reattributes_to_the_decider() {
        // Both rules grant the name provisionally through unknown
        // CIDRs; "wide" wins the query-time tie by document order.
        // The 8.x answer only the second rule covers, so the record
        // must name it, not the provisional granter.
        let split = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Deny,
                vec![
                    allow_cidrs("wide", &["a.test"], &["10.0.0.0/8"]),
                    allow_cidrs("narrow", &["b.test"], &["8.0.0.0/8"]),
                ],
                DnsPolicy::default(),
            ),
            1,
            vec![a_answer([8, 8, 8, 8], 300)],
            true,
        );
        let response = ask(&split, 0x1011, b"\x01x\x04test\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 0);
        let record = next_record(&split);
        assert_eq!(record.verdict, RecordVerdict::Allow);
        assert_eq!(record.rule_id.as_deref(), Some("narrow"));
    }

    #[test]
    fn allowed_names_forward_insert_and_relay() {
        let harness = harness(
            allowlist_bundle(),
            1,
            vec![a_answer([93, 184, 216, 34], 300)],
            true,
        );
        let response =
            ask(&harness, 0x1001, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
        assert_eq!(&response[0..2], &[0x10, 0x01]);
        assert_eq!(response[3] & 0x0f, 0);
        harness
            .upstream_queries
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream hit");
        match harness
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("insert requested")
        {
            NetdToDaemon::InsertAddrs {
                name,
                rule,
                addrs,
                ttl_secs,
                ..
            } => {
                assert_eq!(name, "registry.npmjs.org");
                assert_eq!(rule.as_deref(), Some("npm"));
                assert_eq!(addrs, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
                assert_eq!(ttl_secs, 310);
            }
            other => panic!("expected insert, got {other:?}"),
        }
        let record = next_record(&harness);
        assert_eq!(record.verdict, RecordVerdict::Allow);
        assert_eq!(record.rule_id.as_deref(), Some("npm"));
        assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
        assert_eq!(record.policy_generation, Some(1));
    }

    #[test]
    fn provisional_allows_collapse_when_no_rule_covers_the_answer() {
        // Mixed rule: the name leg misses and the CIDR leg is Unknown at
        // T2, so the name decision forwards provisionally...
        let mut rule = allow_rule("web", &["svc.test"]);
        rule.cidrs = vec!["10.200.0.0/24".to_string()];
        let denied = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Deny,
                vec![rule],
                DnsPolicy::default(),
            ),
            1,
            vec![a_answer([8, 8, 8, 8], 300)],
            true,
        );
        let response = ask(&denied, 0x2001, b"\x04evil\x07invalid\x00", 1).expect("answered");
        // ...the forward completes the knowledge (upstream sees it)...
        denied
            .upstream_queries
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream hit");
        // ...and the public answer collapses to NXDOMAIN with no insert.
        assert_eq!(response[3] & 0x0f, 3);
        assert!(denied.daemon.requests.try_recv().is_err());
        let record = next_record(&denied);
        assert_eq!(record.verdict, RecordVerdict::Deny);
        assert_eq!(record.rule_id.as_deref(), Some("default"));

        // An in-rule answer stands: relayed and inserted.
        let mut rule = allow_rule("web", &["svc.test"]);
        rule.cidrs = vec!["10.200.0.0/24".to_string()];
        let allowed = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Deny,
                vec![rule],
                DnsPolicy::default(),
            ),
            1,
            vec![a_answer([10, 200, 0, 10], 300)],
            true,
        );
        let response = ask(&allowed, 0x2002, b"\x03svc\x04test\x00", 1).expect("relayed");
        assert_eq!(response[3] & 0x0f, 0);
        match allowed
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("insert requested")
        {
            NetdToDaemon::InsertAddrs {
                name, rule, addrs, ..
            } => {
                assert_eq!(name, "svc.test");
                assert_eq!(rule.as_deref(), Some("web"));
                assert_eq!(addrs, vec!["10.200.0.10".parse::<IpAddr>().unwrap()]);
            }
            other => panic!("expected insert, got {other:?}"),
        }
    }

    #[test]
    fn default_allowed_names_insert_without_a_rule() {
        let open = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Allow,
                Vec::new(),
                DnsPolicy::default(),
            ),
            1,
            vec![a_answer([93, 184, 216, 34], 300)],
            true,
        );
        let response = ask(&open, 0x1011, b"\x07example\x03com\x00", 1).expect("relayed");
        assert_eq!(response[3] & 0x0f, 0);
        match open
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("insert requested")
        {
            NetdToDaemon::InsertAddrs { rule, .. } => assert_eq!(rule, None),
            other => panic!("expected insert, got {other:?}"),
        }
    }

    #[test]
    fn denied_names_answer_nxdomain_without_upstreaming() {
        let harness = harness(
            allowlist_bundle(),
            1,
            vec![a_answer([93, 184, 216, 34], 300)],
            true,
        );
        let response =
            ask(&harness, 0x1002, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 3);
        assert!(harness.daemon.requests.try_recv().is_err());
        assert!(harness.upstream_queries.try_recv().is_err());
        let record = next_record(&harness);
        assert_eq!(record.verdict, RecordVerdict::Deny);
        assert_eq!(record.rule_id.as_deref(), Some("default"));
        assert!(record.answers.is_empty());
    }

    #[test]
    fn on_deny_refused_and_sinkhole_shape_answers() {
        let refused_dns = DnsPolicy {
            on_deny: OnDeny::Refused,
            ..DnsPolicy::default()
        };
        let refused = harness(
            bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), refused_dns),
            1,
            Vec::new(),
            true,
        );
        let response =
            ask(&refused, 0x1003, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 5);

        let sink_dns = DnsPolicy {
            on_deny: OnDeny::Sinkhole,
            sinkhole_address: Some("192.0.2.1".parse().unwrap()),
            ..DnsPolicy::default()
        };
        let sink = harness(
            bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), sink_dns),
            1,
            Vec::new(),
            true,
        );
        let response = ask(&sink, 0x1004, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
        let records = dns_wire::parse_answers(&response).expect("sink parses");
        assert_eq!(records[0].rdata, vec![192, 0, 2, 1]);

        // No explicit address: the proxy-served default, not NXDOMAIN.
        let default_dns = DnsPolicy {
            on_deny: OnDeny::Sinkhole,
            sinkhole_address: None,
            ..DnsPolicy::default()
        };
        let default = harness(
            bundle(Mode::Enforce, DefaultAction::Deny, Vec::new(), default_dns),
            1,
            Vec::new(),
            true,
        );
        let response =
            ask(&default, 0x1005, b"\x04evil\x07example\x03com\x00", 1).expect("answered");
        let records = dns_wire::parse_answers(&response).expect("default sink parses");
        assert_eq!(
            records[0].rdata,
            vec![192, 0, 2, 1],
            "default sinkhole must answer its address"
        );
    }

    #[test]
    fn monitor_mode_relays_soft_denies_as_would_deny() {
        let monitoring = harness(
            bundle(
                Mode::Monitor,
                DefaultAction::Deny,
                vec![allow_rule("npm", &["registry.npmjs.org"])],
                DnsPolicy::default(),
            ),
            1,
            vec![a_answer([93, 184, 216, 34], 300)],
            true,
        );
        let response = ask(&monitoring, 0x1005, b"\x04evil\x07example\x03com\x00", 1)
            .expect("relayed in monitor");
        assert_eq!(response[3] & 0x0f, 0);
        monitoring
            .upstream_queries
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream hit");
        let record = next_record(&monitoring);
        assert_eq!(record.verdict, RecordVerdict::WouldDeny);
        assert_eq!(record.mode, Mode::Monitor);
        assert!(
            monitoring.daemon.requests.try_recv().is_err(),
            "monitor must not insert: no T1 consumer"
        );
    }

    #[test]
    fn observed_table_isolates_names_workspaces_and_expiry() {
        let table = ObservedTable::new();
        let workspace: IpAddr = "10.200.0.12".parse().unwrap();
        let other: IpAddr = "10.200.0.13".parse().unwrap();
        let addr: IpAddr = "10.200.0.1".parse().unwrap();
        table.note(workspace, "tls.test", &[addr], 60);
        assert!(table.contains(workspace, "tls.test", addr));
        // Another name sharing the workspace must not inherit it.
        assert!(!table.contains(workspace, "server.test", addr));
        // Another workspace must not inherit it either.
        assert!(!table.contains(other, "tls.test", addr));
        // Zero TTL expires on arrival.
        table.note(workspace, "gone.test", &[addr], 0);
        assert!(!table.contains(workspace, "gone.test", addr));
    }

    fn wire_name(dotted: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in dotted.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn cname_chains_past_the_hop_budget_fail_closed() {
        // 17 CNAME hops with no denies anywhere: the scan budget
        // ends at 16 with chain left, so the answer must deny
        // rather than admit unscanned members.
        let mut answers = Vec::new();
        let mut owner = wire_name("shop.example.com");
        for hop in 0..17 {
            let target = wire_name(&format!("hop{hop}.cdn.test"));
            answers.push(rr(&owner, dns_wire::RTYPE_CNAME, 300, &target));
            owner = target;
        }
        let chained = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Allow,
                Vec::new(),
                DnsPolicy::default(),
            ),
            1,
            answers,
            true,
        );
        let response =
            ask(&chained, 0x1007, b"\x04shop\x07example\x03com\x00", 1).expect("answered");
        assert_ne!(response[3] & 0x0f, 0);
        let record = next_record(&chained);
        assert_eq!(record.verdict, RecordVerdict::Deny);
        assert_eq!(
            record.rule_id.as_deref(),
            Some("builtin:cname-chain-too-long")
        );
    }

    #[test]
    fn cname_chain_aware_denies_cloaked_trackers() {
        let cloaked = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Allow,
                vec![deny_rule("no-track", &["tracker.example"])],
                DnsPolicy::default(),
            ),
            1,
            vec![
                rr(
                    &[0xc0, 0x0c],
                    dns_wire::RTYPE_CNAME,
                    300,
                    b"\x07tracker\x07example\x00",
                ),
                rr(
                    b"\x07tracker\x07example\x00",
                    dns_wire::RTYPE_A,
                    300,
                    &[203, 0, 113, 7],
                ),
            ],
            true,
        );
        let response =
            ask(&cloaked, 0x1006, b"\x04shop\x07example\x03com\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 3);
        let record = next_record(&cloaked);
        assert_eq!(record.verdict, RecordVerdict::Deny);
        assert_eq!(record.rule_id.as_deref(), Some("no-track"));
    }

    #[test]
    fn relayed_https_answers_lose_their_ech_param() {
        // Priority 1, root target, one ECH parameter.
        let mut rdata = vec![0x00, 0x01, 0x00];
        rdata.extend_from_slice(&dns_wire::SVC_PARAM_ECH.to_be_bytes());
        rdata.extend_from_slice(&[0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
        let https = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Allow,
                Vec::new(),
                DnsPolicy::default(),
            ),
            1,
            vec![rr(&[0xc0, 0x0c], dns_wire::RTYPE_HTTPS, 300, &rdata)],
            true,
        );
        let response = ask(&https, 0x1010, b"\x07example\x03com\x00", 65).expect("answered");
        let records = dns_wire::parse_answers(&response).expect("parses");
        assert_eq!(records.len(), 1);
        let hints = records[0].https.clone().expect("hints");
        assert!(!hints.has_ech, "relayed hints must not offer ECH");
    }

    #[test]
    fn cname_chain_aware_allows_unlisted_cdn_targets() {
        let cdn = harness(
            allowlist_bundle(),
            1,
            vec![
                rr(
                    &[0xc0, 0x0c],
                    dns_wire::RTYPE_CNAME,
                    300,
                    b"\x05cdn01\x07example\x03net\x00",
                ),
                rr(
                    b"\x05cdn01\x07example\x03net\x00",
                    dns_wire::RTYPE_A,
                    300,
                    &[93, 184, 216, 34],
                ),
            ],
            true,
        );
        let response = ask(&cdn, 0x1007, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
        assert_eq!(response[3] & 0x0f, 0);
        let record = next_record(&cdn);
        assert_eq!(record.verdict, RecordVerdict::Allow);
    }

    #[test]
    fn rebinding_answers_fail_closed_unless_excepted() {
        let rebound = harness(
            allowlist_bundle(),
            1,
            vec![a_answer([192, 168, 1, 1], 300)],
            true,
        );
        let response =
            ask(&rebound, 0x1008, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 2);
        let record = next_record(&rebound);
        assert_eq!(record.verdict, RecordVerdict::Deny);
        assert_eq!(record.reason, Reason::RebindingBlocked);
        assert!(rebound.daemon.requests.try_recv().is_err());

        let excepted = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Deny,
                vec![allow_cidrs(
                    "corp",
                    &["intranet.corp.example"],
                    &["192.168.0.0/16"],
                )],
                DnsPolicy::default(),
            ),
            1,
            vec![a_answer([192, 168, 1, 1], 300)],
            true,
        );
        let response =
            ask(&excepted, 0x1009, b"\x08intranet\x04corp\x07example\x00", 1).expect("relayed");
        assert_eq!(response[3] & 0x0f, 0);
    }

    #[test]
    fn disabling_private_blocking_relays_private_but_not_unusable() {
        let open = DnsPolicy {
            block_private_answers: false,
            ..DnsPolicy::default()
        };
        let lan = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Allow,
                Vec::new(),
                open.clone(),
            ),
            1,
            vec![a_answer([192, 168, 1, 1], 300)],
            true,
        );
        let response = ask(&lan, 0x100c, b"\x03lan\x04test\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 0, "private relays when unblocked");
        let zero = harness(
            bundle(Mode::Enforce, DefaultAction::Allow, Vec::new(), open),
            1,
            vec![a_answer([0, 0, 0, 0], 300)],
            true,
        );
        let response = ask(&zero, 0x100d, b"\x04zero\x04test\x00", 1).expect("answered");
        assert_ne!(
            response[3] & 0x0f,
            0,
            "unusable answers drop unconditionally"
        );
    }

    #[test]
    fn builtin_ranges_ignore_the_rebinding_exception() {
        // 169.254.169.254 with an explicit CIDR rule: the rebinding
        // filter excepts it, but hardcoded metadata protection still
        // denies at collapse. Explicit listing opens RFC1918, ULA,
        // and CGNAT answers only — never builtin ranges.
        let meta = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Deny,
                vec![allow_cidrs("meta", &["meta.test"], &["169.254.169.254/32"])],
                DnsPolicy::default(),
            ),
            1,
            vec![a_answer([169, 254, 169, 254], 300)],
            true,
        );
        let response = ask(&meta, 0x100b, b"\x04meta\x04test\x00", 1).expect("answered");
        assert_ne!(response[3] & 0x0f, 0);
        let record = next_record(&meta);
        assert_eq!(record.verdict, RecordVerdict::Deny);
        assert_eq!(record.rule_id.as_deref(), Some("builtin:metadata"));
    }

    #[test]
    fn refused_insertions_fail_closed_with_capacity() {
        let refused = harness(
            allowlist_bundle(),
            1,
            vec![a_answer([93, 184, 216, 34], 300)],
            false,
        );
        let response =
            ask(&refused, 0x100a, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 2);
        let record = next_record(&refused);
        assert_eq!(record.verdict, RecordVerdict::Deny);
        assert_eq!(record.reason, Reason::Capacity);
        assert_eq!(record.rule_id.as_deref(), Some("npm"));
    }

    #[test]
    fn cached_answers_serve_without_upstreaming() {
        let cached = harness(
            allowlist_bundle(),
            1,
            vec![a_answer([93, 184, 216, 34], 300)],
            true,
        );
        let first = ask(&cached, 0x100b, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
        assert_eq!(&first[0..2], &[0x10, 0x0b]);
        cached
            .upstream_queries
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream hit once");
        let second = ask(&cached, 0x200b, b"\x08registry\x05npmjs\x03org\x00", 1)
            .expect("served from cache");
        assert_eq!(&second[0..2], &[0x20, 0x0b]);
        assert_eq!(&second[2..], &first[2..]);
        assert!(cached.upstream_queries.try_recv().is_err());
        let _ = next_record(&cached);
        let record = next_record(&cached);
        assert_eq!(record.verdict, RecordVerdict::Allow);
        assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
    }

    #[test]
    fn aaaa_suppression_answers_empty_without_v6_egress() {
        let suppressed = harness(allowlist_bundle(), 1, Vec::new(), true);
        let response =
            ask(&suppressed, 0x100c, b"\x08registry\x05npmjs\x03org\x00", 28).expect("answered");
        assert_eq!(response[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert!(suppressed.upstream_queries.try_recv().is_err());
        let record = next_record(&suppressed);
        assert_eq!(record.verdict, RecordVerdict::Allow);
    }

    #[test]
    fn v6_answers_filter_without_egress_and_insert_with_it() {
        let name = b"\x08registry\x05npmjs\x03org\x00";
        let aaaa = [
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x07,
        ];
        let answers = vec![
            a_answer([93, 184, 216, 34], 300),
            rr(&[0xc0, 0x0c], dns_wire::RTYPE_AAAA, 300, &aaaa),
        ];
        // Without egress only v4 reaches the record and the insertion.
        let gated = harness(allowlist_bundle(), 1, answers.clone(), true);
        let response = ask(&gated, 0x1010, name, 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 0);
        let record = next_record(&gated);
        assert_eq!(record.verdict, RecordVerdict::Allow);
        assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
        match gated
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("insert")
        {
            NetdToDaemon::InsertAddrs { addrs, .. } => {
                assert_eq!(addrs, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
            }
            other => panic!("expected InsertAddrs, got {other:?}"),
        }
        // With egress both families insert.
        let mut dual = harness(allowlist_bundle(), 1, answers, true);
        dual.policy = workspace_policy_v6(allowlist_bundle(), 1);
        let response = ask(&dual, 0x1011, name, 28).expect("answered");
        assert_eq!(response[3] & 0x0f, 0);
        let record = next_record(&dual);
        assert_eq!(
            record.answers,
            vec!["93.184.216.34".to_string(), "2001:db8::7".to_string(),]
        );
        match dual
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("insert")
        {
            NetdToDaemon::InsertAddrs { addrs, .. } => {
                assert_eq!(
                    addrs,
                    vec![
                        "93.184.216.34".parse::<IpAddr>().unwrap(),
                        "2001:db8::7".parse::<IpAddr>().unwrap(),
                    ]
                );
            }
            other => panic!("expected InsertAddrs, got {other:?}"),
        }
    }

    #[test]
    fn strict_cname_requires_every_member_allowed() {
        let dns = DnsPolicy {
            cname: CnameMode::Strict,
            ..DnsPolicy::default()
        };
        let strict = harness(
            bundle(
                Mode::Enforce,
                DefaultAction::Deny,
                vec![allow_rule("npm", &["registry.npmjs.org"])],
                dns,
            ),
            1,
            vec![
                rr(
                    &[0xc0, 0x0c],
                    dns_wire::RTYPE_CNAME,
                    300,
                    b"\x05cdn01\x07example\x03net\x00",
                ),
                rr(
                    b"\x05cdn01\x07example\x03net\x00",
                    dns_wire::RTYPE_A,
                    300,
                    &[93, 184, 216, 34],
                ),
            ],
            true,
        );
        let response =
            ask(&strict, 0x100e, b"\x08registry\x05npmjs\x03org\x00", 1).expect("answered");
        assert_eq!(response[3] & 0x0f, 3);
        let record = next_record(&strict);
        assert_eq!(record.verdict, RecordVerdict::Deny);
    }

    #[test]
    fn negative_answers_cache_on_the_soa_minimum() {
        let mname = b"\x02ns\x07example\x03com\x00";
        let rname = b"\x05admin\x07example\x03com\x00";
        let mut rdata = Vec::from(&mname[..]);
        rdata.extend_from_slice(rname);
        for value in [1u32, 7200, 3600, 1209600, 120] {
            rdata.extend_from_slice(&value.to_be_bytes());
        }
        let soa = rr(&[0xc0, 0x0c], dns_wire::RTYPE_SOA, 3600, &rdata);
        let nx = harness_with(
            bundle(
                Mode::Enforce,
                DefaultAction::Allow,
                Vec::new(),
                DnsPolicy::default(),
            ),
            1,
            Vec::new(),
            vec![soa],
            3,
            (true, true),
        );
        let first = ask(&nx, 0x100f, b"\x07missing\x07example\x03com\x00", 1).expect("relayed");
        assert_eq!(first[3] & 0x0f, 3);
        nx.upstream_queries
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream hit once");
        let second =
            ask(&nx, 0x200f, b"\x07missing\x07example\x03com\x00", 1).expect("served from cache");
        assert_eq!(&second[0..2], &[0x20, 0x0f]);
        assert_eq!(second[3] & 0x0f, 3);
        assert!(nx.upstream_queries.try_recv().is_err());
        assert!(nx.daemon.requests.try_recv().is_err());
    }

    #[test]
    fn silent_daemons_time_out_closed() {
        let (client, _silent) = UnixStream::pair().expect("socketpair");
        let pending: PendingInserts = Arc::new(Mutex::new(HashMap::new()));
        let inserts = InsertClient::new(Arc::new(Mutex::new(client)), pending);
        let admitted = inserts.request(
            WORKSPACE.parse().unwrap(),
            1,
            "registry.npmjs.org",
            Some("npm"),
            &["93.184.216.34".parse().unwrap()],
            310,
        );
        assert!(!admitted);
    }

    #[test]
    fn cache_reput_does_not_grow_the_order_queue() {
        let cache = DnsCache::new();
        let key = CacheKey {
            workspace: "10.200.0.1".parse().unwrap(),
            generation: 1,
            name: "x.test".to_string(),
            qtype: 1,
        };
        for _ in 0..100 {
            cache.put(key.clone(), vec![1], Vec::new(), 300);
        }
        let inner = cache.inner.lock().expect("lock");
        assert_eq!(inner.map.len(), 1);
        assert_eq!(
            inner.order.len(),
            1,
            "re-put must refresh in place, not queue duplicates"
        );
    }

    #[test]
    fn cache_entries_do_not_cross_generations() {
        let first = harness(
            allowlist_bundle(),
            1,
            vec![a_answer([93, 184, 216, 34], 300)],
            true,
        );
        ask(&first, 0x1010, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
        first
            .upstream_queries
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream hit");
        // Same enforcer, new generation: the old template must not serve.
        let policy2 = workspace_policy(allowlist_bundle(), 2);
        first
            .enforcer
            .policies
            .lock()
            .expect("table")
            .insert(WORKSPACE.parse().unwrap(), Arc::clone(&policy2));
        let response = first
            .enforcer
            .handle(
                &query_packet(0x2010, b"\x08registry\x05npmjs\x03org\x00", 1),
                peer(),
                Protocol::Udp,
                &first.upstreams,
                &policy2,
            )
            .expect("relayed");
        assert_eq!(&response[0..2], &[0x20, 0x10]);
        first
            .upstream_queries
            .recv_timeout(Duration::from_secs(5))
            .expect("upstream hit again");
    }

    #[test]
    fn eviction_drops_one_workspace_across_generations() {
        // Policy installs evict the re-rendered workspace so cached
        // answers resolve fresh and re-insert their pins; neighbors
        // keep serving from cache.
        let cache = DnsCache::new();
        let key = |workspace: &str, generation: u64| CacheKey {
            workspace: workspace.parse().unwrap(),
            generation,
            name: "svc.test".to_string(),
            qtype: 1,
        };
        cache.put(
            key("10.200.0.9", 2),
            vec![1],
            vec!["10.0.0.1".to_string()],
            300,
        );
        cache.put(
            key("10.200.0.9", 3),
            vec![2],
            vec!["10.0.0.2".to_string()],
            300,
        );
        cache.put(
            key("10.200.0.10", 2),
            vec![3],
            vec!["10.0.0.3".to_string()],
            300,
        );
        cache.evict_workspace("10.200.0.9".parse().unwrap());
        assert!(cache.get(&key("10.200.0.9", 2)).is_none());
        assert!(cache.get(&key("10.200.0.9", 3)).is_none());
        assert!(cache.get(&key("10.200.0.10", 2)).is_some());
    }

    #[test]
    fn wire_ttls_clamp_to_the_effective_bounds() {
        let clamped = harness(
            allowlist_bundle(),
            1,
            vec![a_answer([93, 184, 216, 34], 86400)],
            true,
        );
        let response =
            ask(&clamped, 0x100d, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
        let records = dns_wire::parse_answers(&response).expect("parses");
        assert_eq!(records[0].ttl, 3600);
        match clamped
            .daemon
            .requests
            .recv_timeout(Duration::from_secs(5))
            .expect("insert requested")
        {
            NetdToDaemon::InsertAddrs { ttl_secs, .. } => assert_eq!(ttl_secs, 3610),
            other => panic!("expected insert, got {other:?}"),
        }
    }
}
