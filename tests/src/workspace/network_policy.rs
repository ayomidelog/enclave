use super::*;

fn temp_workspace(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-monitor-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp workspace dir");
    dir
}

#[test]
fn monitor_marker_presence_is_the_switch() {
    let dir = temp_workspace("marker");
    assert!(!network_monitor_enabled(&dir));
    std::fs::write(monitor_marker_path(&dir), "on\n").expect("write marker");
    assert!(network_monitor_enabled(&dir));
    std::fs::remove_file(monitor_marker_path(&dir)).expect("remove marker");
    assert!(!network_monitor_enabled(&dir));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn monitor_toggle_rejects_unknown_workspaces() {
    let dir = temp_workspace("unknown");
    let error = set_network_monitor(&dir, "demo", "app", true).expect_err("unknown workspace");
    assert!(
        format!("{error:#}").contains("demo"),
        "unexpected error: {error:#}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
