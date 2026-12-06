use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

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

pub fn operation_finished(kind: &str, result: &str, duration: Duration) {
    global().record_operation(kind, result, duration);
}

pub fn plugin_finished(plugin: &str, outcome: &str, duration: Duration) {
    global().record_plugin(plugin, outcome, duration);
}

pub fn queue_enqueued(class: &'static str) {
    global().record_enqueue(class);
}

pub fn queue_dequeued(class: &'static str) {
    global().record_dequeue(class);
}

pub fn queue_removed(class: &'static str, count: usize) {
    global().record_removed(class, count);
}

pub fn lease_event(event: &'static str) {
    global().record_lease(event);
}

/// One ingested network decision: the decisions counter always, the
/// rule-hits counter when a rule decided.
pub fn network_decision(
    project: &str,
    workspace: &str,
    tier: &str,
    verdict: &str,
    reason: &str,
    rule_id: Option<&str>,
) {
    global().record_network_decision(project, workspace, tier, verdict, reason, rule_id);
}

/// One T2 answer: counted under its verdict, with upstream latency
/// when the query left the box (cache answers carry none).
pub fn network_dns_query(project: &str, workspace: &str, result: &str, latency: Option<Duration>) {
    global().record_network_dns(project, workspace, result, latency);
}

/// Flows cut by revocation on a policy apply.
pub fn network_flows_revoked(workspace: &str, count: u64) {
    global().record_network_flows_revoked(workspace, count);
}

/// How long the oldest queued request per class has waited, if any.
pub fn queue_oldest_ms() -> [(&'static str, Option<u64>); 3] {
    global().oldest_ms()
}

pub fn note_progress() {
    global().record_progress();
}

pub fn last_progress_ms() -> Option<u64> {
    global().last_progress()
}

impl Metrics {
    fn record_lease(&self, event: &'static str) {
        *self
            .leases
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entry(event)
            .or_insert(0) += 1;
    }

    fn record_enqueue(&self, class: &'static str) {
        if self.queue(class).fetch_add(1, Ordering::Relaxed) == 0 {
            self.queue_oldest
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .insert(class, Instant::now());
        }
    }

    fn record_dequeue(&self, class: &'static str) {
        let depth = self.queue(class);
        let mut current = depth.load(Ordering::Relaxed);
        while current > 0 {
            match depth.compare_exchange(current, current - 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => {
                    if current == 1 {
                        self.queue_oldest
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .remove(&class);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn record_removed(&self, class: &'static str, count: usize) {
        if count == 0 {
            return;
        }
        let depth = self.queue(class);
        let mut current = depth.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(count as i64).max(0);
            match depth.compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => {
                    if next == 0 {
                        self.queue_oldest
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .remove(&class);
                    }
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn oldest_ms(&self) -> [(&'static str, Option<u64>); 3] {
        let oldest = self
            .queue_oldest
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        ["control", "transfer", "exec"].map(|class| {
            (
                class,
                oldest.get(class).map(|at| at.elapsed().as_millis() as u64),
            )
        })
    }

    fn record_progress(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as u64)
            .unwrap_or(0);
        self.last_progress_ms.store(now, Ordering::Relaxed);
    }

    fn last_progress(&self) -> Option<u64> {
        match self.last_progress_ms.load(Ordering::Relaxed) {
            0 => None,
            millis => Some(millis),
        }
    }
}

pub fn queue_depths() -> [(&'static str, u64); 3] {
    let metrics = global();
    [
        (
            "control",
            metrics.control_depth.load(Ordering::Relaxed).max(0) as u64,
        ),
        (
            "transfer",
            metrics.transfer_depth.load(Ordering::Relaxed).max(0) as u64,
        ),
        (
            "exec",
            metrics.exec_depth.load(Ordering::Relaxed).max(0) as u64,
        ),
    ]
}

pub fn queue_reset() {
    global().control_depth.store(0, Ordering::Relaxed);
    global().transfer_depth.store(0, Ordering::Relaxed);
    global().exec_depth.store(0, Ordering::Relaxed);
    global()
        .project_depths
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    global()
        .queue_oldest
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
    global().last_progress_ms.store(0, Ordering::Relaxed);
}

pub(crate) fn project_queue_enqueued(project: &str, class: &'static str) {
    global().change_project_depth(project, class, 1);
}

pub(crate) fn project_queue_dequeued(project: &str, class: &'static str) {
    global().change_project_depth(project, class, -1);
}

pub(crate) fn project_queue_removed(project: &str, class: &'static str, count: usize) {
    if count > 0 {
        global().change_project_depth(project, class, -(count as i64));
    }
}

impl Metrics {
    fn record_operation(&self, kind: &str, result: &str, duration: Duration) {
        let mut operations = self
            .operations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stats = operations.entry(kind.to_string()).or_default();
        *stats.results.entry(result.to_string()).or_default() += 1;
        stats.latency.observe(duration.as_secs_f64());
    }

    fn record_plugin(&self, plugin: &str, outcome: &str, duration: Duration) {
        let mut plugins = self
            .plugins
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stats = plugins.entry(plugin.to_string()).or_default();
        *stats.outcomes.entry(outcome.to_string()).or_default() += 1;
        stats.duration.observe(duration.as_secs_f64());
    }

    fn change_project_depth(&self, project: &str, class: &'static str, delta: i64) {
        let mut depths = self
            .project_depths
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let key = (project.to_string(), class);
        let current = depths.get(&key).copied().unwrap_or(0) as i64;
        let next = (current + delta).max(0) as u64;
        if next == 0 {
            depths.remove(&key);
        } else {
            depths.insert(key, next);
        }
    }

    fn queue(&self, class: &'static str) -> &AtomicI64 {
        match class {
            "control" => &self.control_depth,
            "transfer" => &self.transfer_depth,
            _ => &self.exec_depth,
        }
    }

    fn record_network_decision(
        &self,
        project: &str,
        workspace: &str,
        tier: &str,
        verdict: &str,
        reason: &str,
        rule_id: Option<&str>,
    ) {
        let mut decisions = self
            .network_decisions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *decisions
            .entry((
                project.to_string(),
                workspace.to_string(),
                tier.to_string(),
                verdict.to_string(),
                reason.to_string(),
            ))
            .or_default() += 1;
        drop(decisions);
        if let Some(rule) = rule_id {
            let mut hits = self
                .network_rule_hits
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *hits
                .entry((project.to_string(), workspace.to_string(), rule.to_string()))
                .or_default() += 1;
        }
    }

    fn record_network_dns(
        &self,
        project: &str,
        workspace: &str,
        result: &str,
        latency: Option<Duration>,
    ) {
        let mut dns = self
            .network_dns
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stats = dns
            .entry((project.to_string(), workspace.to_string()))
            .or_default();
        *stats.results.entry(result.to_string()).or_default() += 1;
        if let Some(latency) = latency {
            stats.latency.observe(latency.as_secs_f64());
        }
    }

    fn record_network_flows_revoked(&self, workspace: &str, count: u64) {
        if count == 0 {
            return;
        }
        let mut revoked = self
            .network_flows_revoked
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *revoked.entry(workspace.to_string()).or_default() += count;
    }

    pub fn render(&self, gauges: Gauges) -> String {
        let mut output = String::new();
        output.push_str("# HELP enclave_up Whether the daemon is serving metrics.\n");
        output.push_str("# TYPE enclave_up gauge\nenclave_up 1\n");
        output.push_str(
            "# HELP enclave_active_workspaces Workspaces in starting or running state.\n",
        );
        output.push_str("# TYPE enclave_active_workspaces gauge\n");
        output.push_str(&format!(
            "enclave_active_workspaces {}\n",
            gauges.active_workspaces
        ));
        output.push_str("# HELP enclave_operations_in_flight Mutating operations running now.\n");
        output.push_str("# TYPE enclave_operations_in_flight gauge\n");
        output.push_str(&format!(
            "enclave_operations_in_flight {}\n",
            gauges.operations_in_flight
        ));
        output.push_str("# HELP enclave_queue_depth Requests waiting in a worker queue.\n");
        output.push_str("# TYPE enclave_queue_depth gauge\n");
        for (class, depth) in [
            ("control", &self.control_depth),
            ("transfer", &self.transfer_depth),
            ("exec", &self.exec_depth),
        ] {
            output.push_str(&format!(
                "enclave_queue_depth{{class=\"{class}\"}} {}\n",
                depth.load(Ordering::Relaxed)
            ));
        }
        output.push_str("# HELP enclave_queue_capacity Worker queue slots by class.\n");
        output.push_str("# TYPE enclave_queue_capacity gauge\n");
        for (class, capacity) in gauges.queue_capacity {
            output.push_str(&format!(
                "enclave_queue_capacity{{class=\"{class}\"}} {capacity}\n"
            ));
        }
        let project_depths = self
            .project_depths
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !project_depths.is_empty() {
            output.push_str(
                "# HELP enclave_project_queue_depth Requests waiting for one project and worker class.\n",
            );
            output.push_str("# TYPE enclave_project_queue_depth gauge\n");
            for ((project, class), depth) in &*project_depths {
                output.push_str(&format!(
                    "enclave_project_queue_depth{{project=\"{}\",class=\"{class}\"}} {depth}\n",
                    escape(project)
                ));
            }
        }
        drop(project_depths);
        let oldest: Vec<(&str, u64)> = self
            .oldest_ms()
            .into_iter()
            .filter_map(|(class, age)| age.map(|age| (class, age)))
            .collect();
        if !oldest.is_empty() {
            output.push_str(
                "# HELP enclave_queue_oldest_ms Age of the longest-waiting queued request.\n",
            );
            output.push_str("# TYPE enclave_queue_oldest_ms gauge\n");
            for (class, age) in oldest {
                output.push_str(&format!(
                    "enclave_queue_oldest_ms{{class=\"{class}\"}} {age}\n"
                ));
            }
        }
        output.push_str("# HELP enclave_audit_entries Append-only audit log entries.\n");
        output.push_str("# TYPE enclave_audit_entries gauge\n");
        output.push_str(&format!("enclave_audit_entries {}\n", gauges.audit_entries));
        output.push_str("# HELP enclave_event_buffer_events Events retained for replay.\n");
        output.push_str("# TYPE enclave_event_buffer_events gauge\n");
        output.push_str(&format!(
            "enclave_event_buffer_events {}\n",
            gauges.event_buffer_events
        ));
        if let Some(lag_ms) = gauges.reconciler_lag_ms {
            output.push_str(
                "# HELP enclave_reconciler_lag_ms Time since the last reconciler pass.\n",
            );
            output.push_str("# TYPE enclave_reconciler_lag_ms gauge\n");
            output.push_str(&format!("enclave_reconciler_lag_ms {lag_ms}\n"));
        }
        output.push_str(
            "# HELP enclave_reconciler_repairs_total Orphaned resources the reconciler repaired.\n",
        );
        output.push_str("# TYPE enclave_reconciler_repairs_total counter\n");
        output.push_str(&format!(
            "enclave_reconciler_repairs_total {}\n",
            gauges.reconciler_repairs
        ));
        if let Some(free) = gauges.disk_free_bytes {
            output.push_str(
                "# HELP enclave_disk_free_bytes Free bytes on the state directory filesystem.\n",
            );
            output.push_str("# TYPE enclave_disk_free_bytes gauge\n");
            output.push_str(&format!("enclave_disk_free_bytes {free}\n"));
        }

        let operations = self
            .operations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        output
            .push_str("# HELP enclave_operations_total Mutating operations by kind and result.\n");
        output.push_str("# TYPE enclave_operations_total counter\n");
        for (kind, stats) in &*operations {
            for (result, count) in &stats.results {
                output.push_str(&format!(
                    "enclave_operations_total{{kind=\"{}\",result=\"{}\"}} {count}\n",
                    escape(kind),
                    escape(result)
                ));
            }
        }
        output.push_str("# HELP enclave_operation_duration_seconds Operation latency by kind.\n");
        output.push_str("# TYPE enclave_operation_duration_seconds histogram\n");
        for (kind, stats) in &*operations {
            render_histogram(
                &mut output,
                "enclave_operation_duration_seconds",
                &format!("kind=\"{}\"", escape(kind)),
                &stats.latency,
            );
        }

        let plugins = self
            .plugins
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        output.push_str("# HELP enclave_plugin_calls_total Policy plugin calls by outcome.\n");
        output.push_str("# TYPE enclave_plugin_calls_total counter\n");
        for (plugin, stats) in &*plugins {
            for (outcome, count) in &stats.outcomes {
                output.push_str(&format!(
                    "enclave_plugin_calls_total{{plugin=\"{}\",outcome=\"{}\"}} {count}\n",
                    escape(plugin),
                    escape(outcome)
                ));
            }
        }
        let leases = self
            .leases
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !leases.is_empty() {
            output.push_str("# HELP enclave_lease_events_total Lease lifecycle events.\n");
            output.push_str("# TYPE enclave_lease_events_total counter\n");
            for (event, count) in &*leases {
                output.push_str(&format!(
                    "enclave_lease_events_total{{event=\"{event}\"}} {count}\n"
                ));
            }
        }
        drop(leases);
        output.push_str("# HELP enclave_plugin_call_duration_seconds Plugin call latency.\n");
        output.push_str("# TYPE enclave_plugin_call_duration_seconds summary\n");
        for (plugin, stats) in &*plugins {
            let label = format!("plugin=\"{}\"", escape(plugin));
            output.push_str(&format!(
                "enclave_plugin_call_duration_seconds_sum{{{label}}} {}\n",
                stats.duration.sum
            ));
            output.push_str(&format!(
                "enclave_plugin_call_duration_seconds_count{{{label}}} {}\n",
                stats.duration.count
            ));
        }
        drop(plugins);
        self.render_network(&mut output, &gauges);
        output
    }

    /// Network policy series. Counters accumulate at ingest; gauges
    /// arrive with the scrape. Domain names never appear as labels:
    /// per-domain data lives in the log and `summary`, not here.
    fn render_network(&self, output: &mut String, gauges: &Gauges) {
        let decisions = self
            .network_decisions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !decisions.is_empty() {
            output.push_str("# HELP enclave_network_decisions_total Policy decisions by project, workspace, tier, verdict, and reason.\n");
            output.push_str("# TYPE enclave_network_decisions_total counter\n");
            for ((project, workspace, tier, verdict, reason), count) in &*decisions {
                output.push_str(&format!(
                    "enclave_network_decisions_total{{project=\"{}\",workspace=\"{}\",tier=\"{tier}\",verdict=\"{verdict}\",reason=\"{reason}\"}} {count}\n",
                    escape(project),
                    escape(workspace),
                ));
            }
        }
        drop(decisions);
        let hits = self
            .network_rule_hits
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !hits.is_empty() {
            output.push_str(
                "# HELP enclave_network_rule_hits_total Decisions attributed to a rule.\n",
            );
            output.push_str("# TYPE enclave_network_rule_hits_total counter\n");
            for ((project, workspace, rule), count) in &*hits {
                output.push_str(&format!(
                    "enclave_network_rule_hits_total{{project=\"{}\",workspace=\"{}\",rule_id=\"{}\"}} {count}\n",
                    escape(project),
                    escape(workspace),
                    escape(rule),
                ));
            }
        }
        drop(hits);
        let dns = self
            .network_dns
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !dns.is_empty() {
            output.push_str("# HELP enclave_network_dns_queries_total DNS answers by verdict.\n");
            output.push_str("# TYPE enclave_network_dns_queries_total counter\n");
            for ((project, workspace), stats) in &*dns {
                for (result, count) in &stats.results {
                    output.push_str(&format!(
                        "enclave_network_dns_queries_total{{project=\"{}\",workspace=\"{}\",result=\"{result}\"}} {count}\n",
                        escape(project),
                        escape(workspace),
                    ));
                }
            }
            output.push_str("# HELP enclave_network_dns_latency_seconds Upstream DNS latency.\n");
            output.push_str("# TYPE enclave_network_dns_latency_seconds histogram\n");
            for ((project, workspace), stats) in &*dns {
                render_histogram(
                    output,
                    "enclave_network_dns_latency_seconds",
                    &format!(
                        "project=\"{}\",workspace=\"{}\"",
                        escape(project),
                        escape(workspace)
                    ),
                    &stats.latency,
                );
            }
        }
        drop(dns);
        let revoked = self
            .network_flows_revoked
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !revoked.is_empty() {
            output
                .push_str("# HELP enclave_network_flows_revoked_total Flows cut by revocation.\n");
            output.push_str("# TYPE enclave_network_flows_revoked_total counter\n");
            for (workspace, count) in &*revoked {
                output.push_str(&format!(
                    "enclave_network_flows_revoked_total{{workspace=\"{}\"}} {count}\n",
                    escape(workspace),
                ));
            }
        }
        drop(revoked);
        if !gauges.network_ipset.is_empty() {
            output
                .push_str("# HELP enclave_network_ipset_entries Held T1 set entries by family.\n");
            output.push_str("# TYPE enclave_network_ipset_entries gauge\n");
            for (workspace, family, entries) in &gauges.network_ipset {
                output.push_str(&format!(
                    "enclave_network_ipset_entries{{workspace=\"{}\",family=\"{family}\"}} {entries}\n",
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_lists.is_empty() {
            output.push_str("# HELP enclave_network_list_entries Installed list entries.\n");
            output.push_str("# TYPE enclave_network_list_entries gauge\n");
            for list in &gauges.network_lists {
                output.push_str(&format!(
                    "enclave_network_list_entries{{list=\"{}\"}} {}\n",
                    escape(&list.list),
                    list.entries
                ));
            }
            output.push_str(
                "# HELP enclave_network_list_age_seconds Seconds since the installed version landed.\n",
            );
            output.push_str("# TYPE enclave_network_list_age_seconds gauge\n");
            for list in &gauges.network_lists {
                if let Some(age) = list.age_secs {
                    output.push_str(&format!(
                        "enclave_network_list_age_seconds{{list=\"{}\"}} {age}\n",
                        escape(&list.list),
                    ));
                }
            }
            output.push_str("# HELP enclave_network_list_last_update_status Whether the last feed update succeeded (1) or failed (0).\n");
            output.push_str("# TYPE enclave_network_list_last_update_status gauge\n");
            for list in &gauges.network_lists {
                if let Some(ok) = list.last_update_ok {
                    output.push_str(&format!(
                        "enclave_network_list_last_update_status{{list=\"{}\"}} {}\n",
                        escape(&list.list),
                        u8::from(ok)
                    ));
                }
            }
        }
        if !gauges.network_enforcer.is_empty() {
            output.push_str(
                "# HELP enclave_network_enforcer_up Whether the enforcer serves the workspace.\n",
            );
            output.push_str("# TYPE enclave_network_enforcer_up gauge\n");
            for (workspace, up) in &gauges.network_enforcer {
                output.push_str(&format!(
                    "enclave_network_enforcer_up{{workspace=\"{}\"}} {up}\n",
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_generations.is_empty() {
            output.push_str(
                "# HELP enclave_network_policy_generation Installed policy generation.\n",
            );
            output.push_str("# TYPE enclave_network_policy_generation gauge\n");
            for (workspace, generation) in &gauges.network_generations {
                output.push_str(&format!(
                    "enclave_network_policy_generation{{workspace=\"{}\"}} {generation}\n",
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_proxy_live.is_empty() {
            output.push_str(
                "# HELP enclave_network_proxy_connections Live proxied connections by mode.\n",
            );
            output.push_str("# TYPE enclave_network_proxy_connections gauge\n");
            for (project, workspace, mode, connections) in &gauges.network_proxy_live {
                output.push_str(&format!(
                    "enclave_network_proxy_connections{{project=\"{}\",workspace=\"{}\",mode=\"{mode}\"}} {connections}\n",
                    escape(project),
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_proxy_handshakes.is_empty() {
            output.push_str("# HELP enclave_network_proxy_handshake_seconds Connection-setup latency by mode.\n");
            output.push_str("# TYPE enclave_network_proxy_handshake_seconds histogram\n");
            for handshake in &gauges.network_proxy_handshakes {
                let labels = format!(
                    "project=\"{}\",workspace=\"{}\",mode=\"{}\"",
                    escape(&handshake.project),
                    escape(&handshake.workspace),
                    handshake.mode
                );
                render_buckets(
                    output,
                    "enclave_network_proxy_handshake_seconds",
                    &labels,
                    &enclave_netd::control::HANDSHAKE_BUCKETS,
                    &handshake.buckets,
                    handshake.count,
                    handshake.sum_secs,
                );
            }
        }
    }
}

/// Render a histogram collected elsewhere (netd handshake buckets),
/// with explicit bounds rather than the local [`BUCKETS`].
fn render_buckets(
    output: &mut String,
    name: &str,
    labels: &str,
    bounds: &[f64],
    buckets: &[u64],
    count: u64,
    sum: f64,
) {
    for (bound, bucket) in bounds.iter().zip(buckets.iter()) {
        output.push_str(&format!(
            "{name}_bucket{{{labels},le=\"{bound}\"}} {bucket}\n"
        ));
    }
    output.push_str(&format!("{name}_bucket{{{labels},le=\"+Inf\"}} {count}\n"));
    output.push_str(&format!("{name}_sum{{{labels}}} {sum}\n"));
    output.push_str(&format!("{name}_count{{{labels}}} {count}\n"));
}

fn render_histogram(output: &mut String, name: &str, labels: &str, histogram: &Histogram) {
    for (index, bound) in BUCKETS.iter().enumerate() {
        output.push_str(&format!(
            "{name}_bucket{{{labels},le=\"{bound}\"}} {}\n",
            histogram.buckets[index]
        ));
    }
    output.push_str(&format!(
        "{name}_bucket{{{labels},le=\"+Inf\"}} {}\n",
        histogram.count
    ));
    output.push_str(&format!("{name}_sum{{{labels}}} {}\n", histogram.sum));
    output.push_str(&format!("{name}_count{{{labels}}} {}\n", histogram.count));
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
#[path = "../../tests/src/metrics/mod.rs"]
mod tests;
