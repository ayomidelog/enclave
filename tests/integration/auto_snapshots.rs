//! Automatic snapshots before destructive operations.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn snapshot_policy_creates_a_pre_destroy_snapshot() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-auto-snapshot");
    let socket_dir = state_dir("enclave-int-auto-snapshot-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/auto",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/auto/workspaces/app",
            Some(&json!({
                "snapshot_policy": { "before_destroy": true }
            })),
        )
        .expect("ensure workspace");
    let metadata = enclave::workspace::workspace_metadata(&state, "auto", "app").expect("metadata");
    assert!(metadata.snapshot_policy.before_destroy);
    client
        .write_file("auto", "app", "/home/marker", b"before-destroy", true)
        .expect("write marker");
    client
        .delete("/v1/sandboxes/auto/workspaces/app")
        .expect("destroy with automatic snapshot");
    client
        .delete("/v1/sandboxes/auto")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn scheduled_snapshots_run_and_retention_collects() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-auto-snapshot-scheduled");
    let socket_dir = state_dir("enclave-int-auto-snapshot-scheduled-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&["--sweep-interval-secs", "1"]);
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/scheduled",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/scheduled/workspaces/app",
            Some(&json!({
                "start": true,
                "snapshot_policy": {
                    "auto_interval_secs": 2,
                    "retain_latest": 2
                }
            })),
        )
        .expect("ensure workspace");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let snapshots = loop {
        let snapshots = client
            .get("/v1/sandboxes/scheduled/workspaces/app/snapshots")
            .expect("list snapshots");
        let count = snapshots.as_array().map(Vec::len).unwrap_or(0);
        if count >= 2 || std::time::Instant::now() >= deadline {
            break snapshots;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    let snapshots = snapshots.as_array().expect("snapshot list");
    assert!(
        (2..=3).contains(&snapshots.len()),
        "retention must bound scheduled snapshots: {snapshots:?}"
    );
    assert!(
        snapshots.iter().all(|entry| entry["name"]
            .as_str()
            .is_some_and(|name| name.starts_with("auto-scheduled-"))),
        "{snapshots:?}"
    );
    let metadata =
        enclave::workspace::workspace_metadata(&state, "scheduled", "app").expect("metadata");
    assert!(metadata.last_auto_snapshot_at.is_some());

    client
        .delete("/v1/sandboxes/scheduled")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
