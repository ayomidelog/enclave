use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn helper_fixture(tag: &str) -> (std::path::PathBuf, WorkspaceMetadata) {
    let dir = std::env::temp_dir().join(format!(
        "enclave-helper-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    // sandbox_runtime_dir walks two parents up from workspace_path, then
    // appends "runtime".
    let workspace_path = dir.join("sandboxes").join("sb").join("ws");
    std::fs::create_dir_all(&workspace_path).unwrap();
    let workspace = WorkspaceMetadata {
        id: "ws-123".to_string(),
        sandbox_id: "sb-123".to_string(),
        name: "dev".to_string(),
        created_at: "2026-03-11T00:00:00Z".to_string(),
        last_request_at: None,
        last_process_activity_at: None,
        last_auto_snapshot_at: None,
        last_stopped_at: None,
        workspace_path: workspace_path.to_string_lossy().into_owned(),
        filesystem_path: String::new(),
        filesystem_mount_target: String::new(),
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
        status: Default::default(),
        runtime_pid: None,
        runtime_starttime_ticks: None,
        namespace_refs: Default::default(),
        keep_running: false,
        idle_stop_after_secs: None,
        destroy_after_secs: None,
        clear_tmp_on_restart: false,
        limits: Default::default(),
        assigned_ip: None,
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    };
    (dir, workspace)
}

fn write_source(dir: &std::path::Path, name: &str, mode: u32) -> std::path::PathBuf {
    let source = dir.join(name);
    std::fs::write(&source, b"fake-helper-binary").unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(mode)).unwrap();
    source
}

#[test]
fn an_executable_source_is_linked_not_copied() {
    let (dir, workspace) = helper_fixture("link");
    let source = write_source(&dir, "source-755", 0o755);
    let helper = prepare_session_helper_from(&workspace, &source).unwrap();
    assert_eq!(
        std::fs::metadata(&helper).unwrap().ino(),
        std::fs::metadata(&source).unwrap().ino(),
        "same inode proves a link, not a copy"
    );
    assert_eq!(
        std::fs::metadata(&helper).unwrap().permissions().mode() & 0o777,
        0o755
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_restricted_source_falls_back_to_a_chmodded_copy() {
    let (dir, workspace) = helper_fixture("copy");
    let source = write_source(&dir, "source-750", 0o750);
    let helper = prepare_session_helper_from(&workspace, &source).unwrap();
    assert_ne!(
        std::fs::metadata(&helper).unwrap().ino(),
        std::fs::metadata(&source).unwrap().ino(),
        "a copy must not share the source inode"
    );
    assert_eq!(
        std::fs::metadata(&helper).unwrap().permissions().mode() & 0o777,
        0o755
    );
    // The fallback must never chmod the source binary itself.
    assert_eq!(
        std::fs::metadata(&source).unwrap().permissions().mode() & 0o777,
        0o750
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
