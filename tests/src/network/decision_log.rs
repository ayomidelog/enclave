use super::*;

use enclave_netd::record::{DecisionRecord, RecordVerdict};
use enclave_netpolicy::rule::Protocol;

fn record(name: &str) -> DecisionRecord {
    DecisionRecord::monitor_dns(
        name.to_string(),
        1,
        "10.200.0.10".parse().unwrap(),
        Protocol::Udp,
        "1.1.1.1:53".parse().unwrap(),
    )
}

fn temp_path(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "enclave-decision-log-{case}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("decisions.log")
}

#[test]
fn push_sequences_and_reads_newest_first() {
    let path = temp_path("seq");
    let mut store = DecisionStore::open(path, 16, u64::MAX);
    assert_eq!(store.push(record("a.example")).expect("push"), 1);
    assert_eq!(store.push(record("b.example")).expect("push"), 2);
    let entries = store.read(None, None, None, 0, 10);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name.as_deref(), Some("b.example"));
    assert_eq!(entries[0].seq, Some(2));
    assert_eq!(entries[1].seq, Some(1));
}

#[test]
fn ring_evicts_oldest_past_capacity() {
    let path = temp_path("ring");
    let mut store = DecisionStore::open(path, 2, u64::MAX);
    for name in ["a.example", "b.example", "c.example"] {
        store.push(record(name)).expect("push");
    }
    let entries = store.read(None, None, None, 0, 10);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name.as_deref(), Some("c.example"));
}

#[test]
fn records_persist_as_json_lines() {
    let path = temp_path("jsonl");
    let mut store = DecisionStore::open(path.clone(), 16, u64::MAX);
    store.push(record("a.example")).expect("push");
    let content = std::fs::read_to_string(&path).expect("read log");
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: DecisionRecord = serde_json::from_str(lines[0]).expect("parse");
    assert_eq!(parsed.name.as_deref(), Some("a.example"));
    assert_eq!(parsed.seq, Some(1));
}

#[test]
fn oversized_log_rotates_to_one_backup() {
    let path = temp_path("rotate");
    let mut store = DecisionStore::open(path.clone(), 16, 10);
    store.push(record("a.example")).expect("push");
    store.push(record("b.example")).expect("push");
    let backup = path.with_extension("log.1");
    assert!(backup.is_file(), "backup generation exists");
    let current = std::fs::read_to_string(&path).expect("read current");
    assert_eq!(current.lines().count(), 1);
}

#[test]
fn reads_filter_by_workspace_verdict_and_seq() {
    let path = temp_path("filter");
    let mut store = DecisionStore::open(path, 16, u64::MAX);
    let mut allowed = record("a.example");
    allowed.workspace = Some("coder".to_string());
    let mut denied = record("b.example");
    denied.workspace = Some("coder".to_string());
    denied.verdict = RecordVerdict::Deny;
    let mut other = record("c.example");
    other.workspace = Some("other".to_string());
    store.push(allowed).expect("push");
    store.push(denied).expect("push");
    store.push(other).expect("push");

    let coder = store.read(None, Some("coder"), None, 0, 10);
    assert_eq!(coder.len(), 2);
    let denies = store.read(None, None, Some(RecordVerdict::Deny), 0, 10);
    assert_eq!(denies.len(), 1);
    let since = store.read(None, None, None, 2, 10);
    assert_eq!(since.len(), 1);
    assert_eq!(since[0].seq, Some(3));
    let limited = store.read(None, None, None, 0, 1);
    assert_eq!(limited.len(), 1);
}

#[test]
fn verdict_filter_values_parse_strictly() {
    assert_eq!(parse_verdict("allow"), Ok(RecordVerdict::Allow));
    assert_eq!(parse_verdict("deny"), Ok(RecordVerdict::Deny));
    assert_eq!(parse_verdict("would_deny"), Ok(RecordVerdict::WouldDeny));
    assert!(parse_verdict("ALLOW").is_err());
    assert!(parse_verdict("").is_err());
}

#[test]
fn name_patterns_match_exact_and_suffix() {
    assert!(matches_name(Some("example.com"), "example.com"));
    assert!(!matches_name(Some("www.example.com"), "example.com"));
    assert!(matches_name(Some("example.com"), "*.example.com"));
    assert!(matches_name(Some("a.b.example.com"), "*.example.com"));
    assert!(!matches_name(Some("other.com"), "*.example.com"));
    assert!(!matches_name(None, "*.example.com"));
}

#[test]
fn summarize_counts_names_and_rules() {
    let path = temp_path("summarize");
    let mut store = DecisionStore::open(path, 16, u64::MAX);
    let mut denied = record("a.example");
    denied.verdict = RecordVerdict::Deny;
    denied.rule_id = Some("block-a".to_string());
    store.push(record("a.example")).expect("push");
    store.push(denied).expect("push");
    store.push(record("b.example")).expect("push");
    let entries = store.read(None, None, None, 0, 10);
    let summary = summarize(&entries, 20);
    assert_eq!(summary["total"], 3);
    assert_eq!(summary["allowed"], 2);
    assert_eq!(summary["denied"], 1);
    assert_eq!(summary["top_names"][0]["name"], "a.example");
    assert_eq!(summary["top_names"][0]["count"], 2);
    assert_eq!(summary["top_names"][0]["denied"], 1);
    assert_eq!(summary["rules"].as_array().expect("rules").len(), 1);
    assert_eq!(summary["rules"][0]["rule_id"], "block-a");
}

#[test]
fn summarize_with_reports_bytes_and_unused_policy() {
    let path = temp_path("summarize-ctx");
    let mut store = DecisionStore::open(path, 16, u64::MAX);
    let mut hit = record("a.example");
    hit.rule_id = Some("used".to_string());
    hit.bytes_out = Some(100);
    hit.bytes_in = Some(50);
    hit.list = Some("allowlist@1".to_string());
    store.push(hit).expect("push");
    let entries = store.read(None, None, None, 0, 10);
    let summary = summarize_with(
        &entries,
        20,
        &[
            ("used".to_string(), "workspace".to_string()),
            ("stale".to_string(), "workspace".to_string()),
        ],
        &["allowlist@1".to_string(), "idle@2".to_string()],
    );
    assert_eq!(summary["top_names"][0]["bytes_out"], 100);
    assert_eq!(summary["top_names"][0]["bytes_in"], 50);
    assert_eq!(summary["unused_rules"].as_array().expect("unused").len(), 1);
    assert_eq!(summary["unused_rules"][0]["rule_id"], "stale");
    assert_eq!(summary["never_hit_lists"], serde_json::json!(["idle@2"]));
}
