use super::*;
use std::io::Write;

#[test]
fn load_config_returns_defaults_for_nonexistent_implicit_path() {
    let config = load_config(None).unwrap();
    assert!(config.socket.is_none());
    assert!(config.state_dir.is_none());
    assert!(config.wait_secs.is_none());
}

#[test]
fn load_config_fails_for_nonexistent_explicit_path() {
    let result = load_config(Some(Path::new("/nonexistent/config.toml")));
    assert!(result.is_err());
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("config file not found"), "got: {}", msg);
}

#[test]
fn load_config_parses_all_fields() {
    let dir = std::env::temp_dir().join(format!("enclave-config-test-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    let mut file = fs::File::create(&path).unwrap();
    writeln!(
        file,
        r#"
socket = "/tmp/enclave.sock"
state_dir = "/var/lib/enclave"
pid_file = "/tmp/enclave.pid"
debootstrap_binary = "/bin/sh"
workspace_apparmor_profile = "enclave-workspace"
workspace_selinux_label = "system_u:system_r:container_t:s0"
suite = "bookworm"
mirror = "http://deb.debian.org/debian"
wait_secs = 15
idle_stop_after_secs = 90
destroy_after_secs = 3600
default_workspace_cpu_percent = 25
default_workspace_max_processes = 512
max_running_workspaces = 8
sweep_interval_secs = 45
sweep_enabled = false
evict_idle = false
task_count_threshold = 2048
detached_process_threshold = 16
"#
    )
    .unwrap();

    let config = load_config(Some(&path)).unwrap();
    assert_eq!(
        config.socket.as_deref(),
        Some(Path::new("/tmp/enclave.sock"))
    );
    assert_eq!(
        config.state_dir.as_deref(),
        Some(Path::new("/var/lib/enclave"))
    );
    assert_eq!(
        config.pid_file.as_deref(),
        Some(Path::new("/tmp/enclave.pid"))
    );
    assert_eq!(config.debootstrap_binary.as_deref(), Some("/bin/sh"));
    assert_eq!(
        config.workspace_apparmor_profile.as_deref(),
        Some("enclave-workspace")
    );
    assert_eq!(
        config.workspace_selinux_label.as_deref(),
        Some("system_u:system_r:container_t:s0")
    );
    assert_eq!(config.suite.as_deref(), Some("bookworm"));
    assert_eq!(
        config.mirror.as_deref(),
        Some("http://deb.debian.org/debian")
    );
    assert_eq!(config.wait_secs, Some(15));
    assert_eq!(config.idle_stop_after_secs, Some(90));
    assert_eq!(config.destroy_after_secs, Some(3600));
    assert_eq!(config.default_workspace_cpu_percent, Some(25.0));
    assert_eq!(config.default_workspace_max_processes, Some(512));
    assert_eq!(config.max_running_workspaces, Some(8));
    assert_eq!(config.sweep_interval_secs, Some(45));
    assert_eq!(config.sweep_enabled, Some(false));
    assert_eq!(config.evict_idle, Some(false));
    assert_eq!(config.task_count_threshold, Some(2048));
    assert_eq!(config.detached_process_threshold, Some(16));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_config_parses_partial_config() {
    let dir = std::env::temp_dir().join(format!("enclave-config-partial-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    fs::write(&path, "wait_secs = 7\n").unwrap();

    let config = load_config(Some(&path)).unwrap();
    assert!(config.socket.is_none());
    assert_eq!(config.wait_secs, Some(7));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_config_rejects_invalid_toml() {
    let dir = std::env::temp_dir().join(format!("enclave-config-invalid-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    fs::write(&path, "this is not valid toml {{{{").unwrap();

    let result = load_config(Some(&path));
    assert!(result.is_err());

    if dir.exists() {
        fs::remove_dir_all(&dir).expect("failed to cleanup temp test dir");
    }
}

#[test]
fn load_config_rejects_invalid_mirror_url() {
    let dir = std::env::temp_dir().join(format!("enclave-config-badmirror-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    fs::write(&path, "suite = \"bookworm\"\nmirror = \"https://\"\n").unwrap();

    let result = load_config(Some(&path));
    assert!(result.is_err());

    if dir.exists() {
        fs::remove_dir_all(&dir).expect("failed to cleanup temp test dir");
    }
}

#[test]
fn load_config_defers_debootstrap_binary_validation_until_bootstrap() {
    let dir = std::env::temp_dir().join(format!("enclave-config-badbinary-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    fs::write(
            &path,
            "debootstrap_binary = \"/path/that/does/not/exist\"\nsuite = \"bookworm\"\nmirror = \"http://deb.debian.org/debian\"\n",
        )
        .unwrap();

    let config =
        load_config(Some(&path)).expect("daemon config should accept cached-rootfs setups");
    assert_eq!(
        config.debootstrap_binary.as_deref(),
        Some("/path/that/does/not/exist")
    );

    if dir.exists() {
        fs::remove_dir_all(&dir).expect("failed to cleanup temp test dir");
    }
}

#[test]
fn load_config_rejects_zero_sweep_interval() {
    let dir =
        std::env::temp_dir().join(format!("enclave-config-zero-sweep-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    fs::write(&path, "sweep_interval_secs = 0\n").unwrap();

    let error = load_config(Some(&path)).expect_err("zero sweep interval must fail");
    assert!(
        format!("{error:#}").contains("sweep_interval_secs"),
        "{error:#}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolve_config_path_prefers_explicit() {
    let path = Path::new("/custom/config.toml");
    assert_eq!(
        resolve_config_path(Some(path)),
        Some(PathBuf::from("/custom/config.toml"))
    );
}

#[test]
fn project_config_is_found_by_walking_up_and_parses_connection_and_project() {
    let root =
        std::env::temp_dir().join(format!("enclave-project-config-{}", uuid::Uuid::new_v4()));
    let nested = root.join("one/two");
    fs::create_dir_all(&nested).expect("nested directory");
    let path = root.join(PROJECT_CONFIG_NAME);
    fs::write(
        &path,
        "[connection]\nsocket = \"/tmp/project.sock\"\n\n[project]\nname = \"alpha\"\n",
    )
    .expect("project config");
    assert_eq!(find_project_config(&nested), Some(path.clone()));
    let parsed = load_project_config(&path).expect("parse project config");
    assert_eq!(
        parsed.connection.expect("connection").socket.as_deref(),
        Some(Path::new("/tmp/project.sock"))
    );
    assert_eq!(
        parsed.project.expect("project").name.as_deref(),
        Some("alpha")
    );
    let _ = fs::remove_dir_all(root);
}

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn without_socket_env<R>(run: impl FnOnce() -> R) -> R {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let saved = std::env::var("ENCLAVE_SOCKET").ok();
    std::env::remove_var("ENCLAVE_SOCKET");
    let result = run();
    if let Some(value) = saved {
        std::env::set_var("ENCLAVE_SOCKET", value);
    }
    result
}

fn project_config(toml: &str) -> ProjectConfig {
    toml::from_str(toml).expect("project config")
}

#[test]
fn connection_resolution_follows_flag_env_file_config_default() {
    without_socket_env(|| {
        let file = project_config("[connection]\nsocket = \"/tmp/file.sock\"\n");
        let user = PathBuf::from("/tmp/user.sock");
        let resolved = resolve_connection(None, false, Some(&file), Some(&user)).expect("resolve");
        assert_eq!(resolved.socket, PathBuf::from("/tmp/file.sock"));
        assert_eq!(resolved.socket_source, "enclave.toml connection.socket");

        let resolved = resolve_connection(None, false, None, Some(&user)).expect("resolve");
        assert_eq!(resolved.socket, user);
        assert_eq!(resolved.socket_source, "user config.toml");

        let resolved = resolve_connection(
            Some(PathBuf::from("/tmp/flag.sock")),
            false,
            Some(&file),
            Some(&user),
        )
        .expect("resolve");
        assert_eq!(resolved.socket, PathBuf::from("/tmp/flag.sock"));
        assert_eq!(resolved.socket_source, "flag --socket");

        let resolved = resolve_connection(None, false, None, None).expect("resolve");
        assert_eq!(resolved.socket, crate::paths::default_socket_path());
        assert_eq!(resolved.socket_source, "default");
    });
    let _guard = ENV_LOCK.lock().expect("env lock");
    std::env::set_var("ENCLAVE_SOCKET", "/tmp/env.sock");
    let file = project_config("[connection]\nsocket = \"/tmp/file.sock\"\n");
    let resolved = resolve_connection(None, false, Some(&file), None).expect("resolve");
    assert_eq!(resolved.socket, PathBuf::from("/tmp/env.sock"));
    assert_eq!(resolved.socket_source, "env ENCLAVE_SOCKET");
    std::env::remove_var("ENCLAVE_SOCKET");
}

#[test]
fn connection_mode_selects_the_user_socket() {
    without_socket_env(|| {
        let file = project_config("[connection]\nmode = \"user\"\n");
        let resolved = resolve_connection(None, false, Some(&file), None).expect("resolve");
        assert_eq!(resolved.socket_source, "enclave.toml connection.mode");
        assert!(resolved.socket.ends_with("enclave/manager.sock"));
        assert_eq!(resolved.mode.as_deref(), Some("user"));

        let explicit =
            project_config("[connection]\nmode = \"user\"\nsocket = \"/tmp/explicit.sock\"\n");
        let resolved = resolve_connection(None, false, Some(&explicit), None).expect("resolve");
        assert_eq!(resolved.socket, PathBuf::from("/tmp/explicit.sock"));

        for mode in ["ephemeral", "remote", "bogus"] {
            let file = project_config(&format!("[connection]\nmode = \"{mode}\"\n"));
            assert!(
                resolve_connection(None, false, Some(&file), None).is_err(),
                "mode {mode} must be refused or invalid"
            );
        }
    });
}

#[test]
fn ssh_connection_mode_is_accepted_and_validated() {
    without_socket_env(|| {
        let file = project_config(
            "[connection]\nmode = \"ssh://deploy@build-01/run/enclave/manager.sock\"\n",
        );
        let resolved = resolve_connection(None, false, Some(&file), None).expect("resolve");
        assert_eq!(
            resolved.mode.as_deref(),
            Some("ssh://deploy@build-01/run/enclave/manager.sock")
        );

        for mode in ["ssh://", "ssh:///run/x.sock"] {
            let file = project_config(&format!("[connection]\nmode = \"{mode}\"\n"));
            assert!(
                resolve_connection(None, false, Some(&file), None).is_err(),
                "mode {mode} must be refused without a destination"
            );
        }
    });
}

#[test]
fn autostart_and_project_come_from_flag_or_file() {
    without_socket_env(|| {
        let file = project_config("[connection]\nautostart = true\n[project]\nid = \"alpha\"\n");
        let resolved = resolve_connection(None, false, Some(&file), None).expect("resolve");
        assert!(resolved.autostart);
        assert_eq!(
            resolved.autostart_source,
            "enclave.toml connection.autostart"
        );
        assert_eq!(resolved.project.as_deref(), Some("alpha"));

        let resolved = resolve_connection(None, true, Some(&file), None).expect("resolve");
        assert_eq!(resolved.autostart_source, "flag --start-daemon");

        let named = project_config("[project]\nname = \"beta\"\n");
        let resolved = resolve_connection(None, false, Some(&named), None).expect("resolve");
        assert_eq!(resolved.project.as_deref(), Some("beta"));

        let conflicted = project_config("[project]\nid = \"a\"\nname = \"b\"\n");
        assert!(resolve_connection(None, false, Some(&conflicted), None).is_err());
    });
}

#[test]
fn runtime_range_is_validated_and_enforced() {
    without_socket_env(|| {
        let current = env!("CARGO_PKG_VERSION");
        let major = current.split('.').next().unwrap_or("0");
        // A bare `^<major>` never matches a prerelease binary (semver
        // excludes prereleases unless the comparator names one), so a
        // `-pre` build must ask for its own tuple.
        let matching_range = if current.contains('-') {
            format!("^{current}")
        } else {
            format!("^{major}")
        };
        let matching = project_config(&format!("[connection]\nruntime = \"{matching_range}\"\n"));
        let resolved = resolve_connection(None, false, Some(&matching), None).expect("resolve");
        assert_eq!(resolved.runtime.as_deref(), Some(matching_range.as_str()));

        let reject = project_config("[connection]\nruntime = \">=9999\"\n");
        let error = resolve_connection(None, false, Some(&reject), None).expect_err("range");
        assert!(error.to_string().contains("requires runtime"), "{error:#}");

        let invalid = project_config("[connection]\nruntime = \"not a range!!!\"\n");
        assert!(resolve_connection(None, false, Some(&invalid), None).is_err());
    });
}

#[test]
fn defaults_section_parses_sandbox_and_template() {
    let file = project_config("[defaults]\nsandbox = \"devbox\"\ntemplate = \"node-20\"\n");
    let resolved = resolve_connection(None, false, Some(&file), None).expect("resolve");
    assert_eq!(resolved.default_sandbox.as_deref(), Some("devbox"));
    assert_eq!(resolved.default_template.as_deref(), Some("node-20"));
}
