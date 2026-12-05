use super::*;
use enclave_netd::record::RecordVerdict;
use enclave_netpolicy::policy::Mode;
use enclave_netpolicy::rule::Protocol;

fn record(name: &str, tier: Tier, verdict: RecordVerdict) -> DecisionRecord {
    let mut record = DecisionRecord::monitor_dns(
        name.to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    record.tier = tier;
    record.verdict = verdict;
    record.mode = Mode::Learn;
    record
}

#[test]
fn aggregate_counts_verdicts_and_t3_ports_only() {
    let mut t2 = record("a.test", Tier::T2, RecordVerdict::Allow);
    t2.answers = vec!["93.184.216.34".to_string(), "93.184.216.35".to_string()];
    t2.ts = "2026-01-01T00:00:01.000Z".to_string();
    let mut t3 = record("a.test", Tier::T3, RecordVerdict::WouldDeny);
    t3.dst_port = Some(443);
    t3.protocol = Some(Protocol::Tcp);
    t3.ts = "2026-01-01T00:00:02.000Z".to_string();
    let mut other = record("b.test", Tier::T2, RecordVerdict::Deny);
    other.ts = "2026-01-01T00:00:03.000Z".to_string();
    let mut nameless = record("x.test", Tier::T3, RecordVerdict::Allow);
    nameless.name = None;
    let aggregate = aggregate(&[t2, t3, other, nameless]);
    assert_eq!(aggregate.len(), 2);
    let a = &aggregate["a.test"];
    assert_eq!((a.hits, a.allowed, a.would_deny, a.denied), (2, 1, 1, 0));
    // T2's upstream 53 never pollutes destination ports.
    assert_eq!(a.ports.iter().collect::<Vec<_>>(), vec![&443]);
    assert_eq!(a.first_seen, "2026-01-01T00:00:01.000Z");
    assert_eq!(a.last_seen, "2026-01-01T00:00:02.000Z");
    assert_eq!(a.sample_ips.len(), 2);
    let b = &aggregate["b.test"];
    assert_eq!(b.denied, 1);
    assert!(b.ports.is_empty());
    let ordered = by_hits(&aggregate);
    assert_eq!(ordered[0].0, "a.test");
}

#[test]
fn generate_filters_sorts_and_slugs() {
    let mut hot = record("Hot.Test", Tier::T3, RecordVerdict::WouldDeny);
    hot.dst_port = Some(443);
    let cold = record("cold.test", Tier::T2, RecordVerdict::Allow);
    let aggregate = aggregate(&[hot.clone(), hot, cold]);
    let generated = generate(&aggregate, GenerateVerdict::Any, 2, 10);
    assert_eq!(generated["names"], serde_json::json!(["Hot.Test"]));
    assert_eq!(generated["text"], serde_json::json!("Hot.Test\n"));
    assert_eq!(
        generated["rules"][0]["id"],
        serde_json::json!("learn-hot-test")
    );
    assert_eq!(generated["rules"][0]["ports"], serde_json::json!([443]));
    // Verdict filters count matching hits only.
    let allowed = generate(&aggregate, GenerateVerdict::Allow, 1, 10);
    assert_eq!(allowed["names"], serde_json::json!(["cold.test"]));
    assert_eq!(allowed["rules"][0]["ports"], serde_json::json!([]));
    let denied = generate(&aggregate, GenerateVerdict::Deny, 1, 10);
    assert_eq!(denied["names"], serde_json::json!([]));
    assert_eq!(denied["text"], serde_json::json!(""));
    assert!(GenerateVerdict::parse("bogus").is_none());
    assert_eq!(slug_id("a.b_c/d"), "learn-a-b-c-d");
}
