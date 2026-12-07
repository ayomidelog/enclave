use super::*;

/// Waiters for snapshot install acks, keyed by request id. Applies
/// block on these so a policy whose lists are not installed never
/// goes live half-gated; a dead `netd` fails them at reap instead
/// of hanging them to the timeout.
pub(crate) struct SnapshotWaits {
    pub(crate) next_id: u64,
    pub(crate) pending: HashMap<u64, std::sync::mpsc::SyncSender<Result<(), String>>>,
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

pub(crate) fn snapshot_waits_lock() -> std::sync::MutexGuard<'static, SnapshotWaits> {
    snapshot_waits()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn complete_snapshot_install(id: u64, result: Result<(), String>) {
    let sender = snapshot_waits_lock().pending.remove(&id);
    if let Some(sender) = sender {
        let _ = sender.try_send(result);
    }
}

/// Waiters for live stats snapshots, keyed by request id. Reads never
/// start `netd`: a missing supervisor answers through `send_op`'s
/// loud failure instead of hanging to the timeout.
pub(crate) struct StatsWaits {
    pub(crate) next_id: u64,
    pub(crate) pending: HashMap<u64, std::sync::mpsc::SyncSender<Result<ForwarderStats, String>>>,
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

pub(crate) fn stats_waits_lock() -> std::sync::MutexGuard<'static, StatsWaits> {
    stats_waits()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn complete_stats_query(id: u64, result: Result<ForwarderStats, String>) {
    let sender = stats_waits_lock().pending.remove(&id);
    if let Some(sender) = sender {
        let _ = sender.try_send(result);
    }
}
