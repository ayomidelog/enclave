use super::*;

#[test]
fn publishes_events_and_resumes_after_a_sequence() {
    let broker = EventBroker::new();
    broker.publish(
        EventType::DaemonStateChanged,
        None,
        None,
        None,
        serde_json::json!({"state": "ready"}),
    );
    broker.publish(
        EventType::WorkspaceStateChanged,
        Some("s".into()),
        Some("w".into()),
        Some("op".into()),
        serde_json::json!({"from": "stopped", "to": "running"}),
    );
    let batch = broker.wait_after(0, Duration::from_millis(1));
    assert_eq!(batch.events.len(), 2);
    assert_eq!(batch.events[1].seq, 2);
    let resumed = broker.wait_after(1, Duration::from_millis(1));
    assert_eq!(resumed.events.len(), 1);
    assert_eq!(resumed.events[0].seq, 2);
}

#[test]
fn reports_a_gap_when_the_requested_sequence_was_evicted() {
    let broker = EventBroker::new();
    for index in 0..EVENT_BUFFER_LIMIT + 2 {
        broker.publish(
            EventType::OperationStarted,
            None,
            None,
            None,
            serde_json::json!({ "index": index }),
        );
    }
    let batch = broker.wait_after(1, Duration::from_millis(1));
    assert_eq!(batch.gap_from, Some(3));
    assert_eq!(batch.events.len(), EVENT_BUFFER_LIMIT);
}
