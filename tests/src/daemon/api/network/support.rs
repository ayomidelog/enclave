use super::*;

pub(crate) fn policy_value() -> Value {
    serde_json::from_str(POLICY).expect("fixture policy parses")
}

pub(crate) fn wrapped_policy() -> Value {
    json!({ "policy": policy_value() })
}

pub(crate) fn log_fixture(workspace: &str) {
    // The singleton store is shared across tests in this binary; unique
    // workspace names isolate each test's window.
    let dir = std::env::temp_dir();
    let mut allow = DecisionRecord::monitor_dns(
        "log-a.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    allow.workspace = Some(workspace.to_string());
    let mut deny = DecisionRecord::monitor_dns(
        "log-b.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    deny.workspace = Some(workspace.to_string());
    deny.verdict = RecordVerdict::Deny;
    deny.rule_id = Some("block-b".to_string());
    decision_log::ingest(&dir, allow).expect("ingest");
    decision_log::ingest(&dir, deny).expect("ingest");
}

pub(crate) fn log_query(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

pub(crate) fn learn_fixture(workspace: &str) {
    // Unique workspace isolates from the shared singleton store.
    use enclave_netpolicy::decide::Tier;
    let dir = std::env::temp_dir();
    for _ in 0..2 {
        let mut allow = DecisionRecord::monitor_dns(
            "learn-a.example".to_string(),
            1,
            "10.200.0.10".parse().unwrap(),
            Protocol::Udp,
            "1.1.1.1:53".parse().unwrap(),
        );
        allow.workspace = Some(workspace.to_string());
        allow.answers = vec!["93.184.216.34".to_string()];
        decision_log::ingest(&dir, allow).expect("ingest");
    }
    let mut would = DecisionRecord::monitor_dns(
        "learn-b.example".to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    );
    would.workspace = Some(workspace.to_string());
    would.tier = Tier::T3;
    would.verdict = RecordVerdict::WouldDeny;
    would.dst_port = Some(443);
    decision_log::ingest(&dir, would).expect("ingest");
}
