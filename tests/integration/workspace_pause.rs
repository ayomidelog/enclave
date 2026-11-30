//! Pausing and resuming a single workspace runtime.

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn pausing_freezes_the_runtime_and_resume_restores_execution() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-workspace-pause");
    let socket_dir = state_dir("enclave-int-workspace-pause-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));

    client
        .put(
            "/v1/sandboxes/pause",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("sandbox");
    client
        .put(
            "/v1/sandboxes/pause/workspaces/app",
            Some(&json!({
                "start": true,
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("workspace");
    client
        .post(
            "/v1/sandboxes/pause/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "printf before > /home/marker"],
                "cwd": "/home"
            })),
        )
        .expect("initial exec");

    let paused = client
        .post("/v1/sandboxes/pause/workspaces/app/pause", Some(&json!({})))
        .expect("pause");
    assert_eq!(paused["current_state"], "paused");
    assert_eq!(
        client
            .get("/v1/sandboxes/pause/workspaces/app/status")
            .expect("status")["status"],
        "paused"
    );
    let blocked = client
        .post(
            "/v1/sandboxes/pause/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "true"],
                "cwd": "/home"
            })),
        )
        .expect_err("a paused workspace must refuse commands");
    assert_eq!(blocked.code(), Some(ErrorCode::WorkspacePaused));

    let resumed = client
        .post(
            "/v1/sandboxes/pause/workspaces/app/resume",
            Some(&json!({})),
        )
        .expect("resume");
    assert_eq!(resumed["current_state"], "running");
    let output = client
        .post(
            "/v1/sandboxes/pause/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "cat /home/marker"],
                "cwd": "/home"
            })),
        )
        .expect("exec after resume");
    assert_eq!(output["exit_code"], 0);

    client
        .delete("/v1/sandboxes/pause")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
