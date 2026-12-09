use super::*;

#[test]
fn pushes_refuse_older_generations_and_pass_current() {
    let gate = applied_gate("10.200.9.22", 5, &["web"]);
    let ip = "10.200.9.22".parse().unwrap();
    assert!(gate.check_push(ip, 4).is_err());
    assert!(gate.check_push(ip, 5).is_ok());
    assert!(gate.check_push(ip, 6).is_ok());
    assert!(gate.check_push("10.200.9.23".parse().unwrap(), 1).is_ok());
}

#[test]
fn insertions_refuse_a_superseded_generation() {
    let mut gate = applied_gate("10.200.9.12", 3, &["npm", "r"]);
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.12".parse().unwrap(),
        2,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::StaleGeneration.reason()));
}

#[test]
fn push_lists_cover_only_live_documented_workspaces() {
    let dir = temp_dir("pushlist");
    let mut workspaces = std::collections::BTreeMap::new();
    let owners = [
        ("ws-run", std::process::id(), true, "10.200.9.70", true),
        ("ws-dead", 42424242, true, "10.200.9.71", true),
        ("ws-stop", std::process::id(), false, "10.200.9.72", true),
        ("ws-plain", std::process::id(), true, "10.200.9.73", false),
    ];
    for (name, pid, running, ip, documented) in owners {
        let workspace_path = dir.join(name);
        std::fs::create_dir_all(&workspace_path).expect("workspace dir");
        if documented {
            let bundle = serde_json::json!({
                "bundle": {
                    "layers": {"workspace": {"default": "deny", "rules": []}},
                    "mode": "enforce",
                    "enforcement": "ip"
                },
                "generation": 1
            });
            std::fs::write(workspace_path.join("netpolicy.json"), bundle.to_string()).expect("doc");
        }
        workspaces.insert(
            name.to_string(),
            crate::workspace::WorkspaceMetadata {
                id: name.to_string(),
                sandbox_id: "sb-push".to_string(),
                name: name.to_string(),
                created_at: "2026-01-01T00:00:00Z".to_string(),
                last_request_at: None,
                last_process_activity_at: None,
                last_auto_snapshot_at: None,
                last_stopped_at: None,
                workspace_path: workspace_path.to_string_lossy().to_string(),
                filesystem_path: dir.join("fs").to_string_lossy().to_string(),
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
                status: if running {
                    crate::workspace::WorkspaceStatus::Running
                } else {
                    crate::workspace::WorkspaceStatus::Stopped
                },
                runtime_pid: running.then_some(pid),
                runtime_starttime_ticks: None,
                namespace_refs: Default::default(),
                keep_running: false,
                idle_stop_after_secs: None,
                destroy_after_secs: None,
                clear_tmp_on_restart: false,
                limits: crate::workspace::WorkspaceLimits::default(),
                assigned_ip: Some(ip.to_string()),
                snapshot_policy: Default::default(),
                cloned_from: None,
                template: None,
            },
        );
    }
    let sandbox = crate::sandbox::SandboxMetadata {
        mesh_links: Vec::new(),
        id: "sb-push".to_string(),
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
    crate::registry::with_registry_mut(&dir, |registry| {
        registry.sandboxes.insert(
            sandbox.id.clone(),
            crate::registry::RegistrySandbox {
                metadata: sandbox.clone(),
                workspaces,
            },
        );
        Ok(())
    })
    .expect("write fixture registry");
    let push = collect_push_list(&dir);
    assert_eq!(push.len(), 1);
    assert_eq!(push[0].0.to_string(), "10.200.9.70");
    assert_eq!(push[0].2, std::process::id());
    assert_eq!(push[0].4.generation, 1);
    let _ = std::fs::remove_dir_all(&dir);
}
