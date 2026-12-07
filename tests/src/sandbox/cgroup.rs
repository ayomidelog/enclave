use super::*;

#[test]
fn cgroup_config_from_limits_no_limits() {
    let config = CgroupConfig::from_limits(None, None, None).unwrap();
    assert!(!config.has_limits());
}

#[test]
fn cgroup_config_from_limits_all_limits() {
    let config = CgroupConfig::from_limits(Some(1024 * 1024), Some(25.0), Some(100)).unwrap();
    assert!(config.has_limits());
    assert_eq!(config.memory_bytes, Some(1024 * 1024));
    assert_eq!(
        config.cpu_quota_us,
        Some(
            crate::resource_limits::cpu_quota_from_machine_percent(25.0, config.cpu_period_us)
                .unwrap()
        )
    );
    assert_eq!(config.cpu_period_us, 100_000);
    assert_eq!(config.pids_max, Some(100));
}

#[test]
fn cgroup_config_partial_limits() {
    let config = CgroupConfig::from_limits(Some(512 * 1024), None, None).unwrap();
    assert!(config.has_limits());
    assert_eq!(config.memory_bytes, Some(512 * 1024));
    assert!(config.cpu_quota_us.is_none());
    assert!(config.pids_max.is_none());
}

#[test]
fn cgroup_v2_availability_check() {
    let _available = is_cgroup_v2_available();
}

#[test]
fn available_controllers_does_not_panic() {
    let _controllers = available_controllers();
}

#[test]
fn cgroup_stats_display() {
    let stats = CgroupStats {
        memory_current_bytes: Some(4096),
        memory_max_bytes: Some("1048576".to_string()),
        pids_current: Some(5),
        pids_max: Some("100".to_string()),
        cpu_max: Some("50000 100000".to_string()),
    };
    let display = stats.to_string();
    assert!(display.contains("memory=4096B/1048576"), "got: {}", display);
    assert!(display.contains("pids=5/100"), "got: {}", display);
    assert!(display.contains("cpu_max=50000 100000"), "got: {}", display);
}

#[test]
fn cgroup_stats_display_defaults() {
    let stats = CgroupStats::default();
    let display = stats.to_string();
    assert!(display.contains("memory=unknown/max"), "got: {}", display);
    assert!(display.contains("pids=unknown/max"), "got: {}", display);
}

#[test]
fn remove_nonexistent_cgroup_is_ok() {
    let result = remove_workspace_cgroup("enclave-nonexistent-test-cgroup-12345");
    assert!(result.is_ok());
}

#[test]
fn validate_cgroup_name_rejects_traversal() {
    assert!(validate_cgroup_name("..").is_err());
    assert!(validate_cgroup_name("/sys/fs/cgroup").is_err());
    assert!(validate_cgroup_name("foo/bar").is_err());
    assert!(validate_cgroup_name("foo\\bar").is_err());
    assert!(validate_cgroup_name("").is_err());
}

#[test]
fn validate_cgroup_name_accepts_safe_names() {
    assert!(validate_cgroup_name("enclave-ws-12345").is_ok());
    assert!(validate_cgroup_name("my_workspace.1").is_ok());
}

#[test]
fn validate_cgroup_name_rejects_single_dot() {
    assert!(validate_cgroup_name(".").is_err());
}

#[test]
fn validate_cgroup_name_rejects_spaces_and_special() {
    assert!(validate_cgroup_name("name with spaces").is_err());
    assert!(validate_cgroup_name("name@host").is_err());
    assert!(validate_cgroup_name("name!").is_err());
    assert!(validate_cgroup_name("name#tag").is_err());
}

#[test]
fn cgroup_config_cpu_only() {
    let config = CgroupConfig::from_limits(None, Some(30.0), None).unwrap();
    assert!(config.has_limits());
    assert!(config.memory_bytes.is_none());
    assert_eq!(
        config.cpu_quota_us,
        Some(
            crate::resource_limits::cpu_quota_from_machine_percent(30.0, config.cpu_period_us)
                .unwrap()
        )
    );
    assert!(config.pids_max.is_none());
}

#[test]
fn cgroup_config_pids_only() {
    let config = CgroupConfig::from_limits(None, None, Some(50)).unwrap();
    assert!(config.has_limits());
    assert!(config.memory_bytes.is_none());
    assert!(config.cpu_quota_us.is_none());
    assert_eq!(config.pids_max, Some(50));
}

#[test]
fn cgroup_config_rejects_zero_cpu_percent() {
    let result = CgroupConfig::from_limits(None, Some(0.0), None);
    assert!(result.is_err());
}

#[test]
fn cgroup_config_large_memory_limit() {
    let gb = 1024 * 1024 * 1024;
    let config = CgroupConfig::from_limits(Some(8 * gb), None, None).unwrap();
    assert!(config.has_limits());
    assert_eq!(config.memory_bytes, Some(8 * gb));
}

#[test]
fn cgroup_stats_partial_values() {
    let stats = CgroupStats {
        memory_current_bytes: Some(0),
        memory_max_bytes: None,
        pids_current: None,
        pids_max: Some("max".to_string()),
        cpu_max: None,
    };
    let display = stats.to_string();
    assert!(display.contains("memory=0B/max"), "got: {}", display);
    assert!(display.contains("pids=unknown/max"), "got: {}", display);
    assert!(display.contains("cpu_max=max"), "got: {}", display);
}

#[test]
fn remove_cgroup_validates_name() {
    let result = remove_workspace_cgroup("..");
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("unsafe"), "got: {}", msg);
}

#[test]
fn ensure_workspace_cgroup_validates_name() {
    let parent = std::path::Path::new("/sys/fs/cgroup");
    let config = CgroupConfig::from_limits(Some(1024), None, None).unwrap();
    let result = ensure_workspace_cgroup(parent, "../escape", &config, true);
    assert!(result.is_err());
}

/// A workspace cgroup with no limits is not created, and neither is a sandbox one.
///
/// The production path creates a workspace cgroup under its sandbox's, so the empty
/// case is the sandbox parent here rather than a top-level name.
#[test]
fn a_cgroup_with_no_limits_is_not_created() {
    let parent = std::path::Path::new("/sys/fs/cgroup");
    let config = CgroupConfig::default();
    let result = ensure_workspace_cgroup(parent, "test-ws", &config, false).unwrap();
    assert!(result.is_none());
}

#[test]
fn daemon_protection_writes_weight_floor_and_membership_v2() {
    let root = std::env::temp_dir().join(format!(
        "enclave-cgroup-test-{}-protect-v2",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    super::protection::protect_daemon_for_test(&root, true);
    let daemon = root.join("enclave-daemon");
    assert_eq!(
        std::fs::read_to_string(daemon.join("cpu.weight")).unwrap(),
        "10000"
    );
    assert_eq!(
        std::fs::read_to_string(daemon.join("memory.low")).unwrap(),
        (256 * 1024 * 1024).to_string()
    );
    assert_eq!(
        std::fs::read_to_string(daemon.join("cgroup.procs"))
            .unwrap()
            .trim(),
        std::process::id().to_string()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_protection_writes_shares_and_soft_limit_v1() {
    let root = std::env::temp_dir().join(format!(
        "enclave-cgroup-test-{}-protect-v1",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    super::protection::protect_daemon_for_test(&root, false);
    let cpu = root.join("cpu").join("enclave-daemon");
    let memory = root.join("memory").join("enclave-daemon");
    assert_eq!(
        std::fs::read_to_string(cpu.join("cpu.shares")).unwrap(),
        "10240"
    );
    assert_eq!(
        std::fs::read_to_string(memory.join("memory.soft_limit_in_bytes")).unwrap(),
        (256 * 1024 * 1024).to_string()
    );
    let _ = std::fs::remove_dir_all(&root);
}
