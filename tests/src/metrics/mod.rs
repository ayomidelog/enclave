use super::*;

#[test]
fn renders_fixed_metric_names_and_histogram_buckets() {
    let metrics = Metrics::default();
    metrics.record_operation("workspace.start", "succeeded", Duration::from_millis(25));
    metrics.record_operation("workspace.start", "failed", Duration::from_millis(500));
    metrics.record_plugin("policy", "allow", Duration::from_millis(10));
    let rendered = metrics.render(Gauges {
        active_workspaces: 2,
        operations_in_flight: 1,
        audit_entries: 7,
        event_buffer_events: 9,
    });
    assert!(rendered.contains("enclave_up 1"));
    assert!(rendered.contains("enclave_active_workspaces 2"));
    assert!(rendered.contains("enclave_operations_in_flight 1"));
    assert!(rendered.contains("enclave_queue_depth{class=\"control\"} 0"));
    assert!(rendered.contains("enclave_audit_entries 7"));
    assert!(rendered.contains("enclave_event_buffer_events 9"));
    assert!(rendered
        .contains("enclave_operations_total{kind=\"workspace.start\",result=\"succeeded\"} 1"));
    assert!(
        rendered.contains("enclave_operations_total{kind=\"workspace.start\",result=\"failed\"} 1")
    );
    assert!(
        rendered.contains("enclave_operation_duration_seconds_count{kind=\"workspace.start\"} 2")
    );
    assert!(rendered.contains(
        "enclave_operation_duration_seconds_bucket{kind=\"workspace.start\",le=\"+Inf\"} 2"
    ));
    assert!(rendered.contains("enclave_plugin_calls_total{plugin=\"policy\",outcome=\"allow\"} 1"));
    assert!(rendered.contains("enclave_plugin_call_duration_seconds_count{plugin=\"policy\"} 1"));
}

#[test]
fn escapes_label_values() {
    let metrics = Metrics::default();
    metrics.record_operation("a\"b\nc", "succeeded", Duration::from_millis(1));
    let rendered = metrics.render(Gauges::default());
    assert!(rendered.contains("kind=\"a\\\"b\\nc\""));
}

#[test]
fn renders_per_project_queue_depth_with_escaped_labels() {
    let metrics = Metrics::default();
    metrics.change_project_depth("alpha", "exec", 3);
    metrics.change_project_depth("a\"b", "control", 1);
    let rendered = metrics.render(Gauges::default());
    assert!(
        rendered.contains("enclave_project_queue_depth{project=\"alpha\",class=\"exec\"} 3"),
        "{rendered}"
    );
    assert!(
        rendered.contains("enclave_project_queue_depth{project=\"a\\\"b\",class=\"control\"} 1"),
        "{rendered}"
    );
}
