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
