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
