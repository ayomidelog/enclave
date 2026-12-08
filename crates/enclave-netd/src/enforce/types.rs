use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use super::super::control::{send_line, NetdToDaemon, INSERT_TIMEOUT};

/// Grace past the effective TTL on T1 set entries, so a connection that
/// starts as an entry expires still finds it.
pub const SET_GRACE_SECS: u64 = 10;

/// Cap on cached answers across all workspaces; FIFO with lazy deletion.
pub const CACHE_CAP: usize = 4096;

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
pub fn pin_netns(pid: u32, expected: Option<u64>) -> Result<std::fs::File, String> {
    if let Some(want) = expected {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|error| format!("cannot read stat for pid {pid}: {error}"))?;
        // Field 22 is the starttime; the comm (field 2) may hold spaces
        // and parens, so split after its closing paren.
        let after_comm = stat
            .rsplit_once(')')
            .map(|(_, rest)| rest)
            .ok_or_else(|| format!("unparseable stat for pid {pid}"))?;
        let mut fields = after_comm.split_whitespace();
        // Fields 3..=21 precede the starttime.
        for _ in 3..22 {
            fields
                .next()
                .ok_or_else(|| format!("unparseable stat for pid {pid}"))?;
        }
        let starttime: u64 = fields
            .next()
            .and_then(|field| field.parse().ok())
            .ok_or_else(|| format!("unparseable starttime for pid {pid}"))?;
        if starttime != want {
            return Err(format!(
                "refusing netns for pid {pid}: starttime {starttime} != {want}"
            ));
        }
    }
    std::fs::File::open(format!("/proc/{pid}/ns/net"))
        .map_err(|error| format!("cannot open netns for pid {pid}: {error}"))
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
            // Hard cap after expiry pruning: a flood of distinct
            // unexpired observations within their TTL would otherwise
            // grow the map without bound.
            while guard.len() > OBSERVED_PRUNE_LEN {
                let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, expires)| **expires)
                    .map(|(key, _)| key.clone())
                else {
                    break;
                };
                guard.remove(&oldest);
            }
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
