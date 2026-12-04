use super::*;

fn temp_state(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-accounting-test-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("state");
    path
}

fn draw() -> WorkspaceDraw {
    WorkspaceDraw {
        memory_bytes: 1024,
        cpu_percent: 50.0,
        disk_bytes: 2048,
    }
}

#[test]
fn sampling_accumulates_per_project_integrals() {
    let state = temp_state("accumulate");
    let start = chrono::Utc::now();
    sample(&state, &[("team".to_string(), draw())], start).expect("first");
    // The first sample only anchors the clock.
    assert_eq!(totals_for(&state, "team").workspace_seconds, 0.0);
    let later = start + chrono::Duration::seconds(10);
    sample(&state, &[("team".to_string(), draw())], later).expect("second");
    let totals = totals_for(&state, "team");
    assert_eq!(totals.workspace_seconds, 10.0);
    assert_eq!(totals.memory_byte_seconds, 10.0 * 1024.0);
    assert_eq!(totals.cpu_percent_seconds, 10.0 * 50.0);
    assert_eq!(totals.disk_byte_seconds, 10.0 * 2048.0);
    assert_eq!(totals_for(&state, "other").workspace_seconds, 0.0);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn sampling_clamps_outage_gaps() {
    let state = temp_state("clamp");
    let start = chrono::Utc::now();
    sample(&state, &[("team".to_string(), draw())], start).expect("first");
    let after_outage = start + chrono::Duration::seconds(100_000);
    sample(&state, &[("team".to_string(), draw())], after_outage).expect("second");
    assert_eq!(totals_for(&state, "team").workspace_seconds, 3600.0);
    let _ = std::fs::remove_dir_all(state);
}
