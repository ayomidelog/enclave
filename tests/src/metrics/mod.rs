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
        reconciler_lag_ms: Some(1500),
        reconciler_repairs: 3,
        disk_free_bytes: Some(1024),
        queue_capacity: [("control", 128), ("transfer", 8), ("exec", 512)],
    });
    assert!(rendered.contains("enclave_up 1"));
    assert!(rendered.contains("enclave_active_workspaces 2"));
    assert!(rendered.contains("enclave_operations_in_flight 1"));
    assert!(rendered.contains("enclave_queue_depth{class=\"control\"} 0"));
    assert!(rendered.contains("enclave_audit_entries 7"));
    assert!(rendered.contains("enclave_event_buffer_events 9"));
    assert!(rendered.contains("enclave_reconciler_lag_ms 1500"));
    assert!(rendered.contains("enclave_reconciler_repairs_total 3"));
    assert!(rendered.contains("enclave_disk_free_bytes 1024"));
    assert!(rendered.contains("enclave_queue_capacity{class=\"control\"} 128"));
    assert!(rendered.contains("enclave_queue_capacity{class=\"exec\"} 512"));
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
fn oldest_queue_age_tracks_busy_and_idle_classes() {
    let metrics = Metrics::default();
    assert!(metrics.oldest_ms().iter().all(|(_, age)| age.is_none()));
    metrics.record_enqueue("exec");
    metrics.record_enqueue("exec");
    std::thread::sleep(std::time::Duration::from_millis(2));
    let exec = metrics
        .oldest_ms()
        .into_iter()
        .find(|(class, _)| *class == "exec")
        .and_then(|(_, age)| age);
    assert!(exec.is_some_and(|age| age >= 1));
    metrics.record_dequeue("exec");
    assert!(metrics
        .oldest_ms()
        .into_iter()
        .find(|(class, _)| *class == "exec")
        .and_then(|(_, age)| age)
        .is_some());
    metrics.record_dequeue("exec");
    assert!(metrics
        .oldest_ms()
        .into_iter()
        .all(|(_, age)| age.is_none()));
}

#[test]
fn progress_starts_empty_and_records_completions() {
    let metrics = Metrics::default();
    assert_eq!(metrics.last_progress(), None);
    metrics.record_progress();
    assert!(metrics.last_progress().is_some());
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

#[test]
fn renders_lease_churn_queue_age_and_absent_gauges() {
    let metrics = Metrics::default();
    metrics.record_lease("acquired");
    metrics.record_lease("acquired");
    metrics.record_lease("released");
    metrics.record_enqueue("control");
    let rendered = metrics.render(Gauges::default());
    assert!(
        rendered.contains("enclave_lease_events_total{event=\"acquired\"} 2"),
        "{rendered}"
    );
    assert!(
        rendered.contains("enclave_lease_events_total{event=\"released\"} 1"),
        "{rendered}"
    );
    assert!(
        rendered.contains("enclave_queue_oldest_ms{class=\"control\"}"),
        "{rendered}"
    );
    assert!(!rendered.contains("enclave_queue_oldest_ms{class=\"exec\"}"));
    assert!(!rendered.contains("enclave_reconciler_lag_ms"));
    assert!(rendered.contains("enclave_reconciler_repairs_total 0"));
    assert!(!rendered.contains("enclave_disk_free_bytes"));
}
