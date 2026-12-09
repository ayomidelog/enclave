use super::*;

#[test]
fn patterns_match_exactly_or_by_wildcard_suffix() {
    assert!(pattern_matches("example.com", "example.com"));
    assert!(pattern_matches("example.com", "EXAMPLE.com."));
    assert!(!pattern_matches("example.com", "other.com"));
    assert!(pattern_matches("*.example.com", "a.example.com"));
    assert!(pattern_matches("*.example.com", "a.b.example.com"));
    assert!(!pattern_matches("*.example.com", "example.com"));
    assert!(!pattern_matches("*.example.com", "badexample.com"));
}

#[test]
fn sets_resolve_per_matching_pattern() {
    let sets = vec![
        ("example.com".to_string(), "allowed_v4_0".to_string()),
        ("*.example.com".to_string(), "allowed_v4_1".to_string()),
    ];
    assert!(matches_sets(&sets, "a.example.com"));
    assert!(!matches_sets(&sets, "other.org"));
    assert_eq!(sets_for(&sets, "a.example.com"), vec!["allowed_v4_1"]);
    assert_eq!(sets_for(&sets, "example.com"), vec!["allowed_v4_0"]);
}

#[test]
fn verdicts_ingest_into_the_decision_store() {
    use std::net::IpAddr;
    let dir = std::env::temp_dir().join(format!("enclave-proxy-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    lock().state_dir = Some(dir.clone());
    let source: IpAddr = "10.200.9.99".parse().unwrap();
    record(VerdictRecord {
        sandbox: None,
        workspace: None,
        name: "setup.invalid",
        qtype: 1,
        verdict: Verdict::Deny,
        addresses: Vec::new(),
        source,
        via_tcp: false,
    });
    // The store is a process-global singleton: filter to our name.
    let entries = crate::network::decision_log::read_recent(&dir, None, None, None, 0, 10_000);
    let mine: Vec<_> = entries
        .iter()
        .filter(|entry| entry.name.as_deref() == Some("setup.invalid"))
        .collect();
    assert_eq!(mine.len(), 1, "proxy verdict ingested");
    assert!(
        mine.iter()
            .all(|entry| entry.verdict == enclave_netd::record::RecordVerdict::Deny),
        "verdicts map"
    );
    lock().state_dir = None;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deny_events_publish_first_then_batch_per_name() {
    use crate::daemon::events::EventBroker;
    let broker = EventBroker::new();
    set_event_broker(std::sync::Arc::clone(&broker));
    let before = broker.len();
    record(VerdictRecord {
        sandbox: Some("sb-batch"),
        workspace: Some("ws-batch"),
        name: "flood.test",
        qtype: 1,
        verdict: Verdict::Deny,
        addresses: Vec::new(),
        source: "10.200.9.98".parse().unwrap(),
        via_tcp: false,
    });
    record(VerdictRecord {
        sandbox: Some("sb-batch"),
        workspace: Some("ws-batch"),
        name: "flood.test",
        qtype: 1,
        verdict: Verdict::Deny,
        addresses: Vec::new(),
        source: "10.200.9.98".parse().unwrap(),
        via_tcp: false,
    });
    record(VerdictRecord {
        sandbox: Some("sb-batch"),
        workspace: Some("ws-batch"),
        name: "flood.test",
        qtype: 1,
        verdict: Verdict::Deny,
        addresses: Vec::new(),
        source: "10.200.9.98".parse().unwrap(),
        via_tcp: false,
    });
    assert_eq!(broker.len(), before + 1, "repeats in one window batch");
    record(VerdictRecord {
        sandbox: Some("sb-batch"),
        workspace: Some("ws-batch"),
        name: "other.test",
        qtype: 1,
        verdict: Verdict::Deny,
        addresses: Vec::new(),
        source: "10.200.9.98".parse().unwrap(),
        via_tcp: false,
    });
    assert_eq!(broker.len(), before + 2, "other names publish");
}
