//! Opt-in Prometheus metrics for the daemon.

mod registry;

pub use registry::{
    global, last_progress_ms, lease_event, network_decision, network_dns_query,
    network_flows_revoked, note_progress, operation_finished, plugin_finished, queue_depths,
    queue_dequeued, queue_enqueued, queue_oldest_ms, queue_removed, queue_reset, Gauges,
    HandshakeGauge, ListGauge, Metrics,
};
pub(crate) use registry::{project_queue_dequeued, project_queue_enqueued, project_queue_removed};
