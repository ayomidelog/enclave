use super::*;

#[test]
fn rate_limit_trips_on_an_empty_bucket_and_refills() {
    let mut gate = applied_gate("10.200.9.16", 1, &["npm", "r"]);
    let ip: IpAddr = "10.200.9.16".parse().unwrap();
    gate.buckets.insert(
        ip,
        Bucket {
            tokens: 0.0,
            last: Instant::now(),
        },
    );
    let (admitted, reason) = handle_insert(
        &mut gate,
        ip,
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::RateLimited.reason()));
    gate.buckets.insert(
        ip,
        Bucket {
            tokens: 0.0,
            last: Instant::now() - Duration::from_secs(10),
        },
    );
    let (admitted, _) = handle_insert(
        &mut gate,
        ip,
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| Ok(()),
    );
    assert!(admitted);
}

#[test]
fn capacity_refuses_past_the_cap() {
    let mut gate = applied_gate("10.200.9.17", 1, &["npm", "r"]);
    let ip: IpAddr = "10.200.9.17".parse().unwrap();
    gate.counts.insert(
        ip,
        CountWindow {
            v4: SET_CAP_PER_WORKSPACE,
            v6: 0,
            started: std::time::Instant::now(),
        },
    );
    let (admitted, reason) = handle_insert(
        &mut gate,
        ip,
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::AtCapacity.reason()));
}

#[test]
fn clearing_a_policy_releases_the_workspace() {
    let mut gate = applied_gate("10.200.9.18", 1, &["npm", "r"]);
    gate.clear("10.200.9.18".parse().unwrap());
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.18".parse().unwrap(),
        1,
        "x.example",
        Some("r"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
}

#[test]
fn insertion_targets_resolve_from_the_registry() {
    let dir = temp_dir("target");
    let sandbox = crate::sandbox::SandboxMetadata {
        mesh_links: Vec::new(),
        id: "sb-target".to_string(),
        name: "sb".to_string(),
        suite: "trixie".to_string(),
        mirror: "http://mirror".to_string(),
        bootstrap_method: Default::default(),
        image: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        sandbox_path: dir.join("sb").to_string_lossy().to_string(),
        rootfs_path: dir.join("rootfs").to_string_lossy().to_string(),
        rootfs_lower_path: None,
        mounted_rootfs_path: String::new(),
        workspaces_path: String::new(),
        home_base_path: String::new(),
        limits: Default::default(),
        status: Default::default(),
    };
    let workspace = crate::workspace::WorkspaceMetadata {
        id: "ws-target".to_string(),
        sandbox_id: sandbox.id.clone(),
        name: "ws".to_string(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
        last_request_at: None,
        last_process_activity_at: None,
        last_auto_snapshot_at: None,
        last_stopped_at: None,
        workspace_path: dir.join("ws").to_string_lossy().to_string(),
        filesystem_path: dir.join("fs").to_string_lossy().to_string(),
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
        status: crate::workspace::WorkspaceStatus::Running,
        runtime_pid: Some(424242),
        runtime_starttime_ticks: None,
        namespace_refs: Default::default(),
        keep_running: false,
        idle_stop_after_secs: None,
        destroy_after_secs: None,
        clear_tmp_on_restart: false,
        limits: crate::workspace::WorkspaceLimits::default(),
        assigned_ip: Some("10.200.9.19".to_string()),
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    };
    crate::registry::with_registry_mut(&dir, |registry| {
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

    let target = resolve_insertion_target(&dir, "10.200.9.19".parse().unwrap()).expect("resolves");
    assert_eq!(target.pid, 424242);
    assert_eq!(target.workspace, "ws");
    assert!(resolve_insertion_target(&dir, "10.200.9.200".parse().unwrap()).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn counts_decay_over_the_max_ttl_window() {
    let ip: IpAddr = "10.200.9.18".parse().unwrap();
    let started = std::time::Instant::now() - Duration::from_secs(MAX_INSERT_TTL_SECS / 2);
    let mut counts = std::collections::HashMap::new();
    counts.insert(
        ip,
        CountWindow {
            v4: 1000,
            v6: 0,
            started,
        },
    );
    let held = InsertionGate::held(&counts, ip);
    assert!(
        (450..=550).contains(&held),
        "half-decayed window reports about half, got {held}"
    );
    let expired = CountWindow {
        v4: 1000,
        v6: 0,
        started: std::time::Instant::now() - Duration::from_secs(MAX_INSERT_TTL_SECS + 60),
    };
    assert_eq!(expired.held_at(std::time::Instant::now()), 0);
}
