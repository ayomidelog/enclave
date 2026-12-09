use super::*;

fn state_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-ca-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("state dir");
    dir
}

fn sandbox_metadata(state: &Path) -> crate::sandbox::SandboxMetadata {
    crate::sandbox::SandboxMetadata {
        mesh_links: Vec::new(),
        id: "sb-ca".to_string(),
        name: "sb".to_string(),
        suite: "trixie".to_string(),
        mirror: "http://mirror".to_string(),
        bootstrap_method: Default::default(),
        image: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        sandbox_path: state.join("sb").to_string_lossy().to_string(),
        rootfs_path: state.join("rootfs").to_string_lossy().to_string(),
        rootfs_lower_path: None,
        mounted_rootfs_path: String::new(),
        workspaces_path: String::new(),
        home_base_path: String::new(),
        limits: Default::default(),
        status: Default::default(),
    }
}

fn register_workspace(state: &Path, workspace_path: &Path) {
    let sandbox = sandbox_metadata(state);
    let workspace = crate::workspace::WorkspaceMetadata {
        id: "ws-ca".to_string(),
        sandbox_id: sandbox.id.clone(),
        name: "ws".to_string(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        last_request_at: None,
        last_process_activity_at: None,
        last_auto_snapshot_at: None,
        last_stopped_at: None,
        workspace_path: workspace_path.to_string_lossy().to_string(),
        filesystem_path: state.join("fs").to_string_lossy().to_string(),
        filesystem_mount_target: "/home".to_string(),
        home_mount_source_path: None,
        sandbox_rootfs_path: sandbox.rootfs_path.clone(),
        overlay_home_base_path: String::new(),
        overlay_home_upper_path: String::new(),
        overlay_home_work_path: String::new(),
        overlay_home_merged_path: String::new(),
        auth_providers: Vec::new(),
        owner: None,
        env_tokens: Vec::new(),
        published_ports: Vec::new(),
        status: crate::workspace::WorkspaceStatus::Stopped,
        runtime_pid: None,
        runtime_starttime_ticks: None,
        namespace_refs: Default::default(),
        keep_running: false,
        idle_stop_after_secs: None,
        destroy_after_secs: None,
        clear_tmp_on_restart: false,
        limits: crate::workspace::WorkspaceLimits::default(),
        assigned_ip: Some("10.200.9.70".to_string()),
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    };
    crate::registry::with_registry_mut(state, |registry| {
        registry.sandboxes.insert(
            sandbox.id.clone(),
            crate::registry::RegistrySandbox {
                metadata: sandbox.clone(),
                workspaces: [(workspace.id.clone(), workspace.clone())]
                    .into_iter()
                    .collect(),
            },
        );
        Ok(())
    })
    .expect("write fixture registry");
}

#[test]
fn attach_records_injects_and_detaches() {
    let state = state_dir("attach");
    let workspace_path = state.join("ws");
    std::fs::create_dir_all(&workspace_path).expect("workspace dir");
    register_workspace(&state, &workspace_path);
    let rootfs = state.join("rootfs");
    std::fs::create_dir_all(&rootfs).expect("rootfs dir");
    // Stopped attach records without injecting (no live rootfs).
    let (path, attachment) = attach(&state, "sb", "ws", None).expect("attaches");
    assert_eq!(path, workspace_path);
    assert_eq!(attachment.project, crate::project::DEFAULT_PROJECT);
    assert!(read_attachment(&workspace_path).expect("reads").is_some());
    // A live rootfs gains the bundle file.
    let (_, _) = attach(&state, "sb", "ws", Some(&rootfs)).expect("re-attaches");
    let injected = rootfs.join("usr/local/share/ca-certificates/enclave-default.crt");
    assert!(injected.is_file(), "bundle injected");
    // Exec env points every ecosystem var at the bundle.
    let env = exec_env(&workspace_path);
    assert_eq!(env.len(), 9);
    assert!(env.iter().any(|(key, value)| key == "SSL_CERT_FILE"
        && value == "/usr/local/share/ca-certificates/enclave-default.crt"));
    // Status lists the attachment; detach removes record and file.
    let attached = attached_workspaces(&state);
    assert_eq!(attached.len(), 1);
    assert_eq!(attached[0].1, "ws".to_string());
    let detached = detach(&state, "sb", "ws", Some(&rootfs)).expect("detaches");
    assert!(detached.is_some());
    assert!(read_attachment(&workspace_path).expect("reads").is_none());
    assert!(!injected.exists(), "bundle removed");
    assert!(exec_env(&workspace_path).is_empty());
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn unknown_selectors_refuse() {
    let state = state_dir("attach-miss");
    attach(&state, "sb", "ws", None).expect_err("unknown workspace refuses");
    detach(&state, "sb", "ws", None).expect_err("unknown workspace refuses");
    let _ = std::fs::remove_dir_all(&state);
}
