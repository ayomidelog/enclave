use super::*;
use chrono::TimeZone;

fn temp_state(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-history-test-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("state");
    path
}

fn draw(memory: u64, cpu: f64, disk: u64) -> WorkspaceDraw {
    WorkspaceDraw {
        memory_bytes: memory,
        cpu_percent: cpu,
        disk_bytes: disk,
    }
}

fn at(hour: u32, min: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 7, hour, min, 0).unwrap()
}

#[test]
fn record_groups_workspace_draws_per_project() {
    let state_dir = temp_state("record");
    record(
        &state_dir,
        &[
            ("acme".to_string(), draw(100, 10.0, 1000)),
            ("acme".to_string(), draw(300, 30.0, 3000)),
            ("other".to_string(), draw(50, 5.0, 500)),
        ],
        at(10, 0),
    )
    .unwrap();
    let buckets = query(&state_dir, "acme", at(9, 0), at(11, 0), Granularity::Raw).unwrap();
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].samples, 1);
    assert_eq!(buckets[0].workspaces_avg, 2.0);
    assert_eq!(buckets[0].memory_bytes_avg, 400.0);
    assert_eq!(buckets[0].cpu_percent_avg, 40.0);
    assert_eq!(buckets[0].disk_bytes_avg, 4000.0);
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn query_buckets_by_hour_and_skips_other_projects() {
    let state_dir = temp_state("bucket");
    record(
        &state_dir,
        &[("acme".to_string(), draw(100, 10.0, 0))],
        at(10, 5),
    )
    .unwrap();
    record(
        &state_dir,
        &[("acme".to_string(), draw(300, 30.0, 0))],
        at(10, 55),
    )
    .unwrap();
    record(
        &state_dir,
        &[("acme".to_string(), draw(500, 50.0, 0))],
        at(11, 5),
    )
    .unwrap();
    record(
        &state_dir,
        &[("other".to_string(), draw(1, 1.0, 0))],
        at(10, 30),
    )
    .unwrap();
    let buckets = query(&state_dir, "acme", at(10, 0), at(12, 0), Granularity::Hour).unwrap();
    assert_eq!(buckets.len(), 2);
    assert_eq!(buckets[0].samples, 2);
    assert_eq!(buckets[0].memory_bytes_avg, 200.0);
    assert_eq!(buckets[0].cpu_percent_avg, 20.0);
    assert_eq!(buckets[1].samples, 1);
    assert_eq!(buckets[1].memory_bytes_avg, 500.0);
    assert!(buckets[0].start.starts_with("2026-12-07T10:00:00"));
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn query_ignores_corrupt_lines_and_out_of_range_samples() {
    let state_dir = temp_state("corrupt");
    record(
        &state_dir,
        &[("acme".to_string(), draw(100, 10.0, 0))],
        at(10, 0),
    )
    .unwrap();
    let day = state_dir.join(HISTORY_DIR).join("2026-12-07.jsonl");
    let mut raw = std::fs::read_to_string(&day).unwrap();
    raw.push_str("this is not json\n{\"ts\": 42}\n");
    std::fs::write(&day, raw).unwrap();
    let buckets = query(&state_dir, "acme", at(9, 0), at(11, 0), Granularity::Raw).unwrap();
    assert_eq!(buckets.len(), 1);
    let empty = query(&state_dir, "acme", at(11, 0), at(12, 0), Granularity::Raw).unwrap();
    assert!(empty.is_empty());
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn record_purges_days_beyond_retention() {
    let state_dir = temp_state("retention");
    let dir = state_dir.join(HISTORY_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("2026-01-01.jsonl"), "{}\n").unwrap();
    std::fs::write(dir.join("2026-12-07.jsonl"), "{}\n").unwrap();
    record(
        &state_dir,
        &[("acme".to_string(), draw(1, 1.0, 0))],
        at(10, 0),
    )
    .unwrap();
    assert!(!dir.join("2026-01-01.jsonl").exists());
    assert!(dir.join("2026-12-07.jsonl").exists());
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn granularity_parsing_rejects_unknown_values() {
    assert_eq!(Granularity::parse("hour"), Some(Granularity::Hour));
    assert_eq!(Granularity::parse("HOURLY"), None);
    assert_eq!(Granularity::parse(""), None);
}
