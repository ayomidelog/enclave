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

#[test]
fn replays_the_log_and_continues_the_sequence() {
    let dir = std::env::temp_dir().join(format!("enclave-events-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("event test dir");
    let broker = EventBroker::open(&dir);
    for index in 0..3 {
        broker.publish(
            EventType::OperationStarted,
            None,
            None,
            None,
            serde_json::json!({ "index": index }),
        );
    }
    drop(broker);

    let reopened = EventBroker::open(&dir);
    let batch = reopened.wait_after(0, Duration::from_millis(1));
    assert_eq!(batch.events.len(), 3);
    assert_eq!(batch.events[2].seq, 3);
    assert_eq!(batch.gap_from, None);
    reopened.publish(
        EventType::OperationFinished,
        None,
        None,
        None,
        serde_json::json!({}),
    );
    let resumed = reopened.wait_after(3, Duration::from_millis(1));
    assert_eq!(resumed.events.len(), 1);
    assert_eq!(resumed.events[0].seq, 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trims_an_overgrown_log_to_the_buffer_on_open() {
    let dir = std::env::temp_dir().join(format!("enclave-events-trim-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("event test dir");
    let log = dir.join("events.jsonl");
    let mut contents = String::new();
    for seq in 1..=(EVENT_BUFFER_LIMIT + 5) as u64 {
        let event = serde_json::json!({
            "seq": seq,
            "type": "operation_started",
            "at": "2026-01-01T00:00:00.000Z",
            "project": "test",
            "data": {},
        });
        contents.push_str(&event.to_string());
        contents.push('\n');
    }
    contents.push_str("not json\n");
    std::fs::write(&log, contents).expect("seed event log");

    let broker = EventBroker::open(&dir);
    let batch = broker.wait_after(0, Duration::from_millis(1));
    assert_eq!(batch.events.len(), EVENT_BUFFER_LIMIT);
    assert_eq!(batch.events[0].seq, 6);
    let lines = std::fs::read_to_string(&log).expect("read trimmed log");
    assert_eq!(lines.lines().count(), EVENT_BUFFER_LIMIT);
    let _ = std::fs::remove_dir_all(&dir);
}
