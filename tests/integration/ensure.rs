//! Concurrent ensure calls against one missing workspace.

use std::thread;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn concurrent_workspace_ensure_calls_share_one_creation() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-ensure-race");
    let socket_dir = state_dir("enclave-int-ensure-race-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(socket.clone());
    client
        .put(
            "/v1/sandboxes/race",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("sandbox");

    let mut handles = Vec::new();
    for _ in 0..8 {
        let socket = socket.clone();
        handles.push(thread::spawn(move || {
            Client::new(socket).put(
                "/v1/sandboxes/race/workspaces/shared",
                Some(&json!({ "start": false })),
            )
        }));
    }
    for handle in handles {
        handle.join().expect("thread").expect("ensure");
    }

    let list = client
        .get("/v1/sandboxes/race/workspaces")
        .expect("workspace list");
    assert_eq!(list.as_array().expect("workspaces").len(), 1);
    client
        .delete("/v1/sandboxes/race")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
