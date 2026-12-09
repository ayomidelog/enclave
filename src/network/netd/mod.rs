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

mod control;
mod doh;
mod fdpass;
mod gate;
mod issuer;
mod push;
mod repush;
mod snapshot;
mod spawn;
mod supervise;
mod waits;

pub use control::stats_snapshot;
pub(super) use control::{connect_control, pump, send_op};
pub use doh::{doh_network_elements, ensure_doh_builtin};
pub(super) use doh::{doh_uncovered_addrs, handle_insert_doh};
pub(super) use fdpass::serve_fd_channel;
#[cfg(test)]
pub(super) use gate::Bucket;
#[cfg(test)]
pub(super) use gate::CountWindow;
pub(super) use gate::{
    exec_insertion, gate_lock, handle_insert, publish_capacity_event, resolve_insertion_target,
    resolve_project, AppliedInfo, InsertExec, InsertTarget, InsertionGate, Refusal,
};
pub(crate) use gate::{insertion_counts, project_url_hosts};
pub(super) use issuer::{bundle_url_hosts, refresh_issuer_union, snapshot_url_hosts};
pub use push::{remove_policy, set_policy};
#[cfg(test)]
pub(super) use repush::collect_push_list;
pub(super) use repush::repush_all_policies;
pub(crate) use repush::{reapply_list_consumers, repush_at_startup};
pub use snapshot::{ensure_policy_snapshots, install_snapshot, remove_snapshots};
pub use spawn::netd_binary;
pub(super) use spawn::{ensure_netd_address, netd_upstreams};
#[cfg(test)]
pub use supervise::ensure_running_with;
pub(crate) use supervise::is_ready;
pub(crate) use supervise::netd_pid;
pub use supervise::{ensure_running, shutdown};
pub(super) use waits::{
    complete_snapshot_install, complete_stats_query, snapshot_waits_lock, stats_waits_lock,
};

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

#[cfg(test)]
#[path = "../../../tests/src/network/netd/mod.rs"]
mod tests;
