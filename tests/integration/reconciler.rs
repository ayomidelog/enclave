//! Reconciliation: unclean-restart repair, the periodic loop, and persisted
//! incomplete cleanups.

use std::time::{Duration, Instant};

use enclave_client::Client;
use serde_json::json;

use super::support::{
    prepare_cached_rootfs, root_only, state_dir, workspace_cgroup_path, TestDaemon,
};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn an_unclean_restart_repairs_and_reports_while_a_clean_one_does_not() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-reconciler-restart");
    let socket_dir = state_dir("enclave-int-reconciler-restart-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/reboot",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    daemon.kill();
    daemon.start();
    let client = Client::new(&socket);
    let report = client
        .get("/v1/daemon/startup-report")
        .expect("startup report");
    assert_eq!(report["previous_exit_clean"], false, "{report}");
    assert!(report["repaired_at"].is_string(), "{report}");
    let journal = std::fs::read_to_string(state.join("events.jsonl")).expect("event journal");
    assert!(
        journal.contains("startup_repair"),
        "an unclean restart must journal the repair"
    );

    let pid = daemon.pid();
    daemon.cli_ok(&["daemon", "stop"]);
    wait_for_exit(pid);
    daemon.start();
    let client = Client::new(&socket);
    let report = client
        .get("/v1/daemon/startup-report")
        .expect("startup report");
    assert_eq!(report["previous_exit_clean"], true, "{report}");
    assert!(report.get("repaired_at").is_none(), "{report}");

    client
        .delete("/v1/sandboxes/reboot")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn the_reconciler_loop_clears_planted_cgroup_drift() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-reconciler-loop");
    let socket_dir = state_dir("enclave-int-reconciler-loop-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_env(
        &[("ENCLAVE_RECONCILE_INTERVAL_SECS", "1")],
        &["--sweep-interval-secs", "1"],
    );
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    let sandbox = client
        .put(
            "/v1/sandboxes/drift",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    let sandbox_id = sandbox["sandbox"]["id"]
        .as_str()
        .expect("sandbox id")
        .to_string();
    client
        .put(
            "/v1/sandboxes/drift/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");

    let sandbox_cgroup =
        std::path::Path::new("/sys/fs/cgroup").join(format!("enclave-sb-{sandbox_id}"));
    wait_until(Duration::from_secs(10), || sandbox_cgroup.is_dir());
    let drift = sandbox_cgroup.join("enclave-ws-drift-probe");
    std::fs::create_dir(&drift).expect("plant drift");
    wait_until(Duration::from_secs(20), || !drift.exists());

    client
        .delete("/v1/sandboxes/drift")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn incomplete_cleanups_persist_until_a_later_teardown_resolves_them() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-reconciler-incomplete");
    let socket_dir = state_dir("enclave-int-reconciler-incomplete-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    let sandbox = client
        .put(
            "/v1/sandboxes/stuck",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    let sandbox_id = sandbox["sandbox"]["id"]
        .as_str()
        .expect("sandbox id")
        .to_string();
    let workspace = client
        .put(
            "/v1/sandboxes/stuck/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");
    let workspace_id = workspace["workspace"]["id"]
        .as_str()
        .expect("workspace id")
        .to_string();

    let nested = workspace_cgroup_path(&sandbox_id, &workspace_id).join("probe-nested");
    wait_until(Duration::from_secs(10), || {
        workspace_cgroup_path(&sandbox_id, &workspace_id).is_dir()
    });
    std::fs::create_dir(&nested).expect("plant the obstruction");
    client
        .post("/v1/sandboxes/stuck/workspaces/app/stop", Some(&json!({})))
        .expect_err("the obstructed stop must fail");

    let journal =
        std::fs::read_to_string(state.join("cleanup-incomplete.jsonl")).expect("incomplete log");
    assert!(
        journal.contains("workspace.stop"),
        "the failed stop must be persisted: {journal}"
    );
    let output = daemon.cli(&["doctor"]);
    assert!(
        output.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("cleanup_incomplete"),
        "doctor must report the persisted entry: {stdout}"
    );

    std::fs::remove_dir(&nested).expect("remove the obstruction");
    client
        .post("/v1/sandboxes/stuck/workspaces/app/stop", Some(&json!({})))
        .expect("the stop succeeds once the obstruction is gone");
    client
        .delete("/v1/sandboxes/stuck/workspaces/app")
        .expect("destroy workspace");
    let output = daemon.cli(&["doctor", "--repair"]);
    assert!(
        output.status.success(),
        "doctor repair failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let journal =
        std::fs::read_to_string(state.join("cleanup-incomplete.jsonl")).expect("incomplete log");
    assert!(
        journal.trim().is_empty(),
        "repair must prune the resolved entry: {journal}"
    );

    client
        .delete("/v1/sandboxes/stuck")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        assert!(Instant::now() < deadline, "condition was not met in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_exit(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "daemon pid {pid} did not exit after stop"
    );
}
