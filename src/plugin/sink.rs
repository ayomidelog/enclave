//! Best-effort audit and event delivery to long-lived sink plugins.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use super::manifest::PluginView;
use super::supervisor;

const QUEUE_DEPTH: usize = 1024;
const DISCOVERY_TTL: Duration = Duration::from_secs(2);
const SHUTDOWN_POLL: Duration = Duration::from_millis(500);
const DROP_WARN_INTERVAL_SECS: u64 = 60;

enum Job {
    Audit(Value),
    Event(Value),
}

struct Hub {
    sender: SyncSender<Job>,
    revision: AtomicU64,
    closed: AtomicBool,
}

static HUB: OnceLock<Arc<Hub>> = OnceLock::new();
static LAST_DROP_WARN: AtomicU64 = AtomicU64::new(0);

pub(crate) fn init(state_dir: &Path) -> Result<()> {
    if HUB.get().is_some() {
        return Ok(());
    }
    // Serialize init: concurrent callers previously both spawned workers
    // and the losing hub (discarded by HUB.set) kept running forever,
    // duplicating delivery and escaping shutdown().
    static INIT_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _init_guard = INIT_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if HUB.get().is_some() {
        return Ok(());
    }
    let (sender, receiver) = sync_channel(QUEUE_DEPTH);
    let hub = Arc::new(Hub {
        sender,
        revision: AtomicU64::new(0),
        closed: AtomicBool::new(false),
    });
    let state_dir = state_dir.to_path_buf();
    let worker = Arc::clone(&hub);
    std::thread::Builder::new()
        .name("enclave-sinks".to_string())
        .spawn(move || run(state_dir, receiver, worker))
        .context("failed to start the plugin sink thread")?;
    let _ = HUB.set(hub);
    // The lock above guarantees we are the only initializer racing to
    // set, so the set must have won; the thread just spawned is the hub's.
    Ok(())
}

pub(crate) fn invalidate() {
    if let Some(hub) = HUB.get() {
        hub.revision.fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) fn shutdown() {
    if let Some(hub) = HUB.get() {
        hub.closed.store(true, Ordering::SeqCst);
    }
}

pub(crate) fn audit(entry: &crate::audit::AuditEntry) {
    let Ok(value) = serde_json::to_value(entry) else {
        return;
    };
    enqueue(Job::Audit(value));
}

pub(crate) fn event(event: &enclave_protocol::Event) {
    let Ok(value) = serde_json::to_value(event) else {
        return;
    };
    enqueue(Job::Event(value));
}

fn enqueue(job: Job) {
    let Some(hub) = HUB.get() else {
        return;
    };
    if hub.closed.load(Ordering::SeqCst) {
        return;
    }
    if let Err(TrySendError::Full(_)) = hub.sender.try_send(job) {
        warn_dropped();
    }
}

fn warn_dropped() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let previous = LAST_DROP_WARN.load(Ordering::Relaxed);
    if now.saturating_sub(previous) < DROP_WARN_INTERVAL_SECS {
        return;
    }
    if LAST_DROP_WARN
        .compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        tracing::warn!("plugin sink queue is full; dropping audit or event records");
    }
}

fn run(state_dir: PathBuf, receiver: Receiver<Job>, hub: Arc<Hub>) {
    let mut cache: Option<(u64, Instant, Vec<PluginView>)> = None;
    loop {
        let job = match receiver.recv_timeout(SHUTDOWN_POLL) {
            Ok(job) => job,
            Err(RecvTimeoutError::Timeout) => {
                if hub.closed.load(Ordering::SeqCst) {
                    break;
                }
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let revision = hub.revision.load(Ordering::SeqCst);
        let stale = cache
            .as_ref()
            .is_none_or(|(cached, at, _)| *cached != revision || at.elapsed() >= DISCOVERY_TTL);
        if stale {
            cache = Some((revision, Instant::now(), sink_plugins(&state_dir)));
        }
        let plugins = &cache.as_ref().expect("sink cache").2;
        match job {
            Job::Audit(entry) => deliver(
                &state_dir,
                plugins,
                "audit",
                "sink.audit",
                json!({ "entry": entry }),
            ),
            Job::Event(event) => deliver(
                &state_dir,
                plugins,
                "events",
                "sink.event",
                json!({ "event": event }),
            ),
        }
    }
}

fn sink_plugins(state_dir: &Path) -> Vec<PluginView> {
    match super::list(state_dir) {
        Ok(plugins) => plugins
            .into_iter()
            .filter(|plugin| plugin.enabled && plugin.kind == "sink")
            .collect(),
        Err(error) => {
            tracing::warn!("failed to discover sink plugins: {error:#}");
            Vec::new()
        }
    }
}

fn deliver(state_dir: &Path, plugins: &[PluginView], sink: &str, method: &str, params: Value) {
    for plugin in plugins
        .iter()
        .filter(|plugin| plugin.sinks.iter().any(|candidate| candidate == sink))
    {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let started = Instant::now();
        match supervisor::global().call(state_dir, plugin, &request) {
            Ok(_) => crate::metrics::plugin_finished(&plugin.name, "sink", started.elapsed()),
            Err(error) => {
                crate::metrics::plugin_finished(&plugin.name, "error", started.elapsed());
                let _ = super::logs::append(
                    state_dir,
                    &plugin.name,
                    &format!("{method} delivery failed: {error:#}"),
                );
            }
        }
    }
}
