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
fn log_entries_filter_by_workspace_and_verdict() {
    record(None, None, "setup.invalid", 1, Verdict::Deny, Vec::new());
    let denied = log_entries(None, Some(Verdict::Deny), 0, 10);
    assert!(denied.iter().any(|entry| entry.name == "setup.invalid"));
    assert!(denied.iter().all(|entry| entry.verdict == Verdict::Deny));
    let missing = log_entries(Some("no-such-workspace"), None, 0, 10);
    assert!(missing.is_empty());
    let high = u64::MAX - 1;
    assert!(log_entries(None, None, high, 10).is_empty());
}

#[test]
fn deny_events_publish_first_then_batch_per_name() {
    use crate::daemon::events::EventBroker;
    let broker = EventBroker::new();
    set_event_broker(std::sync::Arc::clone(&broker));
    let before = broker.len();
    record(
        Some("sb-batch"),
        Some("ws-batch"),
        "flood.test",
        1,
        Verdict::Deny,
        Vec::new(),
    );
    record(
        Some("sb-batch"),
        Some("ws-batch"),
        "flood.test",
        1,
        Verdict::Deny,
        Vec::new(),
    );
    record(
        Some("sb-batch"),
        Some("ws-batch"),
        "flood.test",
        1,
        Verdict::Deny,
        Vec::new(),
    );
    assert_eq!(broker.len(), before + 1, "repeats in one window batch");
    record(
        Some("sb-batch"),
        Some("ws-batch"),
        "other.test",
        1,
        Verdict::Deny,
        Vec::new(),
    );
    assert_eq!(broker.len(), before + 2, "other names publish");
}
