use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

mod record;
mod render;
mod store;

pub use record::{
    last_progress_ms, lease_event, network_decision, network_dns_query, network_flows_revoked,
    note_progress, operation_finished, plugin_finished, queue_depths, queue_dequeued,
    queue_enqueued, queue_oldest_ms, queue_removed, queue_reset,
};
pub(crate) use record::{project_queue_dequeued, project_queue_enqueued, project_queue_removed};

const BUCKETS: [f64; 8] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1.0, 5.0];

#[derive(Default)]
struct Histogram {
    buckets: [u64; BUCKETS.len()],
    count: u64,
    sum: f64,
}

impl Histogram {
    fn observe(&mut self, seconds: f64) {
        for (index, bound) in BUCKETS.iter().enumerate() {
            if seconds <= *bound {
                self.buckets[index] += 1;
            }
        }
        self.count += 1;
        self.sum += seconds;
    }
}

#[derive(Default)]
struct OperationStats {
    results: BTreeMap<String, u64>,
    latency: Histogram,
}

#[derive(Default)]
struct PluginStats {
    outcomes: BTreeMap<String, u64>,
    duration: Histogram,
}

#[derive(Default)]
struct DnsStats {
    results: BTreeMap<String, u64>,
    latency: Histogram,
}

/// (project, workspace, tier, verdict, reason).
type DecisionKey = (String, String, String, String, String);
/// (project, workspace, rule id).
type RuleKey = (String, String, String);
/// (project, workspace).
type DnsKey = (String, String);

pub struct Metrics {
    operations: Mutex<BTreeMap<String, OperationStats>>,
    plugins: Mutex<BTreeMap<String, PluginStats>>,
    control_depth: AtomicI64,
    transfer_depth: AtomicI64,
    exec_depth: AtomicI64,
    project_depths: Mutex<BTreeMap<(String, &'static str), u64>>,
    queue_oldest: Mutex<BTreeMap<&'static str, Instant>>,
    last_progress_ms: AtomicU64,
    leases: Mutex<BTreeMap<&'static str, u64>>,
    network_decisions: Mutex<BTreeMap<DecisionKey, u64>>,
    network_rule_hits: Mutex<BTreeMap<RuleKey, u64>>,
    network_dns: Mutex<BTreeMap<DnsKey, DnsStats>>,
    network_flows_revoked: Mutex<BTreeMap<String, u64>>,
}

/// One list's scrape-time state for the list gauges.
#[derive(Debug, Clone, Default)]
pub struct ListGauge {
    pub list: String,
    pub entries: u64,
    pub age_secs: Option<u64>,
    pub last_update_ok: Option<bool>,
}

/// One proxy handshake histogram for the handshake series.
#[derive(Debug, Clone, Default)]
pub struct HandshakeGauge {
    pub project: String,
    pub workspace: String,
    pub mode: String,
    pub count: u64,
    pub sum_secs: f64,
    pub buckets: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Gauges {
    pub active_workspaces: u64,
    pub operations_in_flight: u64,
    pub audit_entries: u64,
    pub event_buffer_events: u64,
    pub reconciler_lag_ms: Option<u64>,
    pub reconciler_repairs: u64,
    pub disk_free_bytes: Option<u64>,
    pub queue_capacity: [(&'static str, u64); 3],
    /// (workspace, family) held T1 set entries.
    pub network_ipset: Vec<(String, String, u64)>,
    pub network_lists: Vec<ListGauge>,
    /// (workspace, enforcer up) for workspaces with an applied document.
    pub network_enforcer: Vec<(String, u64)>,
    /// (workspace, installed policy generation).
    pub network_generations: Vec<(String, u64)>,
    /// (project, workspace, mode, live connections).
    pub network_proxy_live: Vec<(String, String, String, u64)>,
    pub network_proxy_handshakes: Vec<HandshakeGauge>,
}

static METRICS: OnceLock<Metrics> = OnceLock::new();

pub fn global() -> &'static Metrics {
    METRICS.get_or_init(Metrics::default)
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            operations: Mutex::new(BTreeMap::new()),
            plugins: Mutex::new(BTreeMap::new()),
            control_depth: AtomicI64::new(0),
            transfer_depth: AtomicI64::new(0),
            exec_depth: AtomicI64::new(0),
            project_depths: Mutex::new(BTreeMap::new()),
            queue_oldest: Mutex::new(BTreeMap::new()),
            last_progress_ms: AtomicU64::new(0),
            leases: Mutex::new(BTreeMap::new()),
            network_decisions: Mutex::new(BTreeMap::new()),
            network_rule_hits: Mutex::new(BTreeMap::new()),
            network_dns: Mutex::new(BTreeMap::new()),
            network_flows_revoked: Mutex::new(BTreeMap::new()),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/src/metrics/mod.rs"]
mod tests;
