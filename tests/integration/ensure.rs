//! Concurrent ensure calls against one missing workspace.

use std::thread;

use enclave_client::Client;
use enclave_protocol::ErrorCode;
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

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn ensure_applies_patch_semantics_with_null_clearing() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-ensure-patch");
    let socket_dir = state_dir("enclave-int-ensure-patch-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/patch",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("sandbox");
    client
        .put(
            "/v1/sandboxes/patch/workspaces/app",
            Some(&json!({
                "start": false,
                "limits": {"memory_mb": 512},
                "lifecycle": {"keep_running": true},
            })),
        )
        .expect("create");

    let cleared = client
        .put(
            "/v1/sandboxes/patch/workspaces/app",
            Some(&json!({
                "start": false,
                "limits": {"memory_mb": null},
                "lifecycle": {"keep_running": null},
            })),
        )
        .expect("clear");
    assert_eq!(cleared["changed"], true, "{cleared}");
    let fields: Vec<&str> = cleared["changes"]
        .as_array()
        .expect("changes")[..]
        .iter()
        .filter_map(|change| change["field"].as_str())
        .collect();
    assert!(fields.contains(&"memory_mb"), "{cleared}");
    assert!(fields.contains(&"keep_running"), "{cleared}");
    for change in cleared["changes"].as_array().expect("changes") {
        assert!(change.get("from").is_some(), "{change}");
        assert!(change.get("to").is_some(), "{change}");
    }
    let status = client
        .get("/v1/sandboxes/patch/workspaces/app/status")
        .expect("status");
    assert_eq!(status["limits"]["memory_bytes"], serde_json::Value::Null);
    assert_eq!(status["keep_running"], false);

    let noop = client
        .put(
            "/v1/sandboxes/patch/workspaces/app",
            Some(&json!({
                "start": false,
                "limits": {"memory_mb": null},
                "lifecycle": {"keep_running": null},
            })),
        )
        .expect("no-op");
    assert_eq!(noop["changed"], false, "{noop}");
    assert_eq!(noop["changes"].as_array().expect("changes").len(), 0);

    let disk = client.put(
        "/v1/sandboxes/patch/workspaces/app",
        Some(&json!({"limits": {"disk_mb": null}})),
    );
    assert_eq!(
        disk.expect_err("null disk must be refused").code(),
        Some(ErrorCode::InvalidArgument)
    );

    client
        .delete("/v1/sandboxes/patch")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
