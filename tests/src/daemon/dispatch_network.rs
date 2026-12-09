use super::*;
use crate::daemon::DaemonConfig;

fn test_config(state_dir: &std::path::Path) -> DaemonConfig {
    DaemonConfig {
        socket_path: state_dir.join("manager.sock"),
        state_dir: state_dir.to_path_buf(),
        pid_file: state_dir.join("manager.pid"),
        debootstrap_binary: "debootstrap".to_string(),
        workspace_apparmor_profile: None,
        workspace_selinux_label: None,
        idle_stop_after_secs: None,
        destroy_after_secs: None,
        default_workspace_cpu_percent: None,
        default_workspace_max_processes: None,
        task_count_threshold: 1024,
        detached_process_threshold: 32,
        max_running_workspaces: None,
        sweep_interval_secs: 30,
        sweep_enabled: false,
        evict_idle: false,
        ephemeral: false,
        socket_group: None,
        metrics_enabled: false,
        audit_max_bytes: 64 * 1024 * 1024,
        audit_retain_files: 10,
        snapshot_high_water_percent: 90,
        allow_host_local: false,
        tls: None,
    }
}

fn state_dir(case: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "enclave-dispatch-net-{case}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("state dir");
    dir
}

fn seed_list(state_dir: &std::path::Path, name: &str, text: &str) {
    crate::network::lists::compile_version(
        state_dir,
        name,
        enclave_netpolicy::lists::ListFormat::Plain,
        text,
        false,
    )
    .expect("compiles");
}

#[test]
fn block_installs_a_system_deny_idempotently() {
    let dir = state_dir("block");
    let config = test_config(&dir);
    let params = serde_json::json!({"target": "evil.example.com", "reason": "incident-1"});
    let first = dispatch_network_block(&params, &config).expect("blocks");
    assert_eq!(first["target"], serde_json::json!("evil.example.com"));
    assert_eq!(first["generation"], serde_json::json!(1));
    assert_eq!(first["workspaces"], serde_json::json!(0));
    let again = dispatch_network_block(&params, &config).expect("idempotent");
    assert_eq!(again["generation"], serde_json::json!(2));
    let layer = crate::network::layers::read_system(&dir)
        .expect("reads")
        .expect("stored");
    assert_eq!(layer.layer.rules.len(), 1);
    assert_eq!(
        layer.layer.rules[0].domains,
        vec!["evil.example.com".to_string()]
    );
    // CIDR targets become CIDR rules; garbage refuses coded.
    let cidr = dispatch_network_block(&serde_json::json!({"target": "10.9.0.0/16"}), &config)
        .expect("blocks cidr");
    assert_eq!(cidr["rule"], serde_json::json!("block-10-9-0-0-16"));
    let bad = dispatch_network_block(&serde_json::json!({"target": "not a name!!"}), &config)
        .expect_err("garbage refuses");
    assert!(matches!(
        crate::error::code_of(&bad),
        crate::error::ErrorCode::NetworkPolicyInvalid
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn feeds_set_validates_and_stores() {
    let dir = state_dir("feeds");
    let config = test_config(&dir);
    seed_list(&dir, "ads", "a.test\n");
    let feed = serde_json::json!({
        "url": "https://lists.example.org/ads.txt",
        "channel": "stable",
        "refresh_secs": 3600,
        "format": "plain",
        "strict": false,
        "max_bytes": 1024 * 1024,
        "max_growth_ratio": 2.0,
    });
    let params = serde_json::json!({"list": "ads", "feed": feed});
    let set = dispatch_network_feeds_set(&params, &config).expect("sets feed");
    assert_eq!(set["list"], serde_json::json!("ads"));
    let manifest = crate::network::lists::read_manifest(&dir, "ads")
        .expect("reads")
        .expect("manifest");
    assert!(manifest.feed.is_some());
    // Plain http to non-loopback refuses; builtins refuse.
    let bad = serde_json::json!({
        "list": "ads",
        "feed": {
            "url": "http://203.0.113.9/ads.txt",
            "channel": "stable",
            "refresh_secs": 3600,
            "format": "plain",
            "strict": false,
            "max_bytes": 1024 * 1024,
            "max_growth_ratio": 2.0,
        },
    });
    dispatch_network_feeds_set(&bad, &config).expect_err("http refuses");
    let builtin = serde_json::json!({"list": "doh-endpoints", "feed": feed});
    dispatch_network_feeds_set(&builtin, &config).expect_err("builtin refuses");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_init_rotate_attach_detach_round_trip() {
    let dir = state_dir("ca");
    let config = test_config(&dir);
    let workspace_path = dir.join("ws");
    std::fs::create_dir_all(&workspace_path).expect("workspace dir");
    register_workspace(&dir, &workspace_path);
    // Rotate before init refuses coded.
    let early = dispatch_network_ca_rotate(&serde_json::json!({}), &config)
        .expect_err("rotate before init refuses");
    assert!(matches!(
        crate::error::code_of(&early),
        crate::error::ErrorCode::NetworkCaUnavailable
    ));
    let init = dispatch_network_ca_init(&serde_json::json!({}), &config).expect("inits");
    assert_eq!(init["created"], serde_json::json!(true));
    let again = dispatch_network_ca_init(&serde_json::json!({}), &config).expect("idempotent");
    assert_eq!(again["created"], serde_json::json!(false));
    let attach = dispatch_network_ca_attach(
        &serde_json::json!({"sandbox": "sb", "workspace": "ws"}),
        &config,
    )
    .expect("attaches");
    assert_eq!(attach["project"], serde_json::json!("default"));
    let rotated = dispatch_network_ca_rotate(&serde_json::json!({}), &config).expect("rotates");
    assert_eq!(rotated["rotated"], serde_json::json!(true));
    let detach = dispatch_network_ca_detach(
        &serde_json::json!({"sandbox": "sb", "workspace": "ws"}),
        &config,
    )
    .expect("detaches");
    assert_eq!(detach["detached"], serde_json::json!(true));
    let _ = std::fs::remove_dir_all(&dir);
}

fn register_workspace(state_dir: &std::path::Path, workspace_path: &std::path::Path) {
    let sandbox = crate::sandbox::SandboxMetadata {
        mesh_links: Vec::new(),
        id: "sb-ca".to_string(),
        name: "sb".to_string(),
        suite: "trixie".to_string(),
        mirror: "http://mirror".to_string(),
        bootstrap_method: Default::default(),
        image: None,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        sandbox_path: state_dir.join("sb").to_string_lossy().to_string(),
        rootfs_path: state_dir.join("rootfs").to_string_lossy().to_string(),
        rootfs_lower_path: None,
        mounted_rootfs_path: String::new(),
        workspaces_path: String::new(),
        home_base_path: String::new(),
        limits: Default::default(),
        status: Default::default(),
    };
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
        filesystem_path: state_dir.join("fs").to_string_lossy().to_string(),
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
        assigned_ip: Some("10.200.9.71".to_string()),
        snapshot_policy: Default::default(),
        cloned_from: None,
        template: None,
    };
    crate::registry::with_registry_mut(state_dir, |registry| {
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
fn rollback_moves_the_channel_and_reapplies() {
    let dir = state_dir("rollback");
    let config = test_config(&dir);
    seed_list(&dir, "ads", "a.test\n");
    seed_list(&dir, "ads", "a.test\nb.test\n");
    crate::network::lists::set_channel(&dir, "ads", "stable", "2").expect("channel");
    let params = serde_json::json!({"list": "ads", "version": "1", "channel": "stable"});
    let rolled = dispatch_network_lists_rollback(&params, &config).expect("rolls back");
    assert_eq!(rolled["version"], serde_json::json!("1"));
    let manifest = crate::network::lists::read_manifest(&dir, "ads")
        .expect("reads")
        .expect("manifest");
    assert_eq!(
        manifest.channels.get("stable").map(String::as_str),
        Some("1")
    );
    let missing = serde_json::json!({"list": "ads", "version": "9", "channel": "stable"});
    dispatch_network_lists_rollback(&missing, &config).expect_err("unknown version refuses");
    let builtin = serde_json::json!({"list": "local-names", "version": "1"});
    dispatch_network_lists_rollback(&builtin, &config).expect_err("builtin refuses");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn profile_save_without_a_bundle_snapshots_the_live_document() {
    use super::super::workspace_handlers::dispatch_workspace_network_profile_save;

    let dir = state_dir("profile-snapshot");
    let config = test_config(&dir);
    let workspace_path = dir.join("ws");
    std::fs::create_dir_all(&workspace_path).expect("workspace dir");
    register_workspace(&dir, &workspace_path);
    let bare = serde_json::json!({"sandbox": "sb", "workspace": "ws", "profile": "snap"});
    let error =
        dispatch_workspace_network_profile_save(&bare, &config).expect_err("nothing to snapshot");
    assert!(
        format!("{error:#}").contains("no live policy document"),
        "unexpected error: {error:#}"
    );
    // CIDR-only: `use` applies, and domains need the nft backend this
    // host may lack.
    let bundle = serde_json::json!({
        "layers": {"workspace": {"default": "deny", "rules": [
            {"id": "a", "action": "allow", "cidrs": ["10.20.0.0/16"]},
        ]}},
        "mode": "enforce",
        "enforcement": "ip",
    });
    let seeded = serde_json::json!({
        "sandbox": "sb",
        "workspace": "ws",
        "profile": "seed",
        "policy": bundle,
    });
    dispatch_workspace_network_profile_save(&seeded, &config).expect("saves seed");
    crate::workspace::use_netpolicy_profile(&dir, "sb", "ws", "seed").expect("applies seed");
    let saved = dispatch_workspace_network_profile_save(&bare, &config).expect("snapshots live");
    assert_eq!(saved["profile"], serde_json::json!("snap"));
    let profile = crate::network::policy_doc::read_profile(&workspace_path, "snap")
        .expect("reads profile")
        .expect("profile stored");
    let live = crate::network::policy_doc::read_doc(&workspace_path)
        .expect("reads doc")
        .expect("doc stored");
    assert_eq!(
        serde_json::to_value(&profile.bundle).expect("profile json"),
        serde_json::to_value(&live.bundle).expect("live json"),
    );
    let _ = std::fs::remove_dir_all(&dir);
}
