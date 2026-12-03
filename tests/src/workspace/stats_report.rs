use super::*;
use crate::workspace::types::WorkspaceStatus;

fn stopped_workspace(dir: &std::path::Path) -> WorkspaceMetadata {
    WorkspaceMetadata {
        id: "ws-stats".to_string(),
        sandbox_id: "sb-stats".to_string(),
        name: "stats".to_string(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        last_request_at: Some("2026-06-01T00:00:00Z".to_string()),
        last_process_activity_at: None,
        last_auto_snapshot_at: None,
        last_stopped_at: None,
        workspace_path: dir.to_string_lossy().to_string(),
        filesystem_path: dir.to_string_lossy().to_string(),
        filesystem_mount_target: "/home".to_string(),
        home_mount_source_path: None,
        sandbox_rootfs_path: String::new(),
        overlay_home_base_path: String::new(),
        overlay_home_upper_path: String::new(),
        overlay_home_work_path: String::new(),
        overlay_home_merged_path: String::new(),
        auth_providers: Vec::new(),
        owner: None,
        env_tokens: Vec::new(),
        published_ports: Vec::new(),
        status: WorkspaceStatus::Stopped,
        runtime_pid: None,
        runtime_starttime_ticks: None,
        namespace_refs: Default::default(),
        keep_running: true,
        idle_stop_after_secs: Some(3600),
        destroy_after_secs: None,
        clear_tmp_on_restart: false,
        limits: Default::default(),
        assigned_ip: None,
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    }
}

#[test]
fn a_stopped_workspace_reports_identity_limits_and_lifecycle() {
    let dir = std::env::temp_dir().join(format!(
        "enclave-stats-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create fixture");
    let workspace = stopped_workspace(&dir);
    let activity = ActivityService::new();
    let report =
        build_workspace_stats(workspace, None, &activity, Some(300)).expect("build stopped report");

    assert_eq!(report.id, "ws-stats");
    assert_eq!(report.status, WorkspaceStatus::Stopped);
    assert_eq!(report.pid, None);
    assert_eq!(report.cpu.usage_usec, None);
    assert_eq!(report.cpu.percent, None);
    assert_eq!(report.memory.current_bytes, None);
    assert!(report.disk.used_bytes.is_some(), "statvfs always answers");
    assert!(!report.disk.quota_backed);
    assert_eq!(report.pids.process_count, 0);
    assert_eq!(report.io.read_bytes, None);
    assert_eq!(report.network.connections, None);
    assert_eq!(report.lifecycle.state, "stopped");
    assert_eq!(
        report.lifecycle.last_activity_at.as_deref(),
        Some("2026-06-01T00:00:00.000Z")
    );
    assert!(report.lifecycle.idle_for_ms.is_some());
    assert_eq!(report.lifecycle.idle_stop_in_ms, None);
    assert!(report.lifecycle.keep_running);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_report_serializes_to_the_nested_snapshot() {
    let dir = std::env::temp_dir().join(format!(
        "enclave-stats-shape-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create fixture");
    let workspace = stopped_workspace(&dir);
    let activity = ActivityService::new();
    let report =
        build_workspace_stats(workspace, None, &activity, Some(300)).expect("build stopped report");
    let json = serde_json::to_value(&report).expect("serialize");
    for block in [
        "cpu",
        "memory",
        "disk",
        "pids",
        "io",
        "network",
        "lifecycle",
    ] {
        assert!(
            json.get(block).is_some_and(|value| value.is_object()),
            "{json}"
        );
    }
    assert_eq!(json["lifecycle"]["state"], "stopped");
    let _ = std::fs::remove_dir_all(&dir);
}
