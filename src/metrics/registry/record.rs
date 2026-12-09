use super::*;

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
