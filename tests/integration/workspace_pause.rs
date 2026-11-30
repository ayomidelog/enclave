//! Pausing and resuming a single workspace runtime.

use std::time::Duration;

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

    let tick = client
        .post(
            "/v1/sandboxes/pause/workspaces/app/exec",
            Some(&json!({
                "argv": [
                    "/bin/sh",
                    "-lc",
                    "i=0; while true; do i=$((i+1)); echo $i > /home/tick; sleep 0.05; done"
                ],
                "cwd": "/home",
                "background": true
            })),
        )
        .expect("background tick");
    let tick_job = tick["job_id"].as_str().expect("tick job id").to_string();
    std::thread::sleep(Duration::from_millis(250));
    let before_pause = client
        .read_file("pause", "app", "/home/tick")
        .expect("tick before pause");
    std::thread::sleep(Duration::from_millis(250));
    let moving = client
        .read_file("pause", "app", "/home/tick")
        .expect("tick while running");
    assert_ne!(before_pause, moving, "the background job did not advance");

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
    let frozen = client
        .read_file("pause", "app", "/home/tick")
        .expect("tick after pause");
    std::thread::sleep(Duration::from_millis(300));
    let still_frozen = client
        .read_file("pause", "app", "/home/tick")
        .expect("tick while paused");
    assert_eq!(frozen, still_frozen, "a paused workspace kept running");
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
    std::thread::sleep(Duration::from_millis(300));
    let resumed_tick = client
        .read_file("pause", "app", "/home/tick")
        .expect("tick after resume");
    assert_ne!(
        still_frozen, resumed_tick,
        "the background job did not resume"
    );
    let already = client
        .post(
            "/v1/sandboxes/pause/workspaces/app/resume",
            Some(&json!({})),
        )
        .expect_err("resuming a running workspace must fail");
    assert_eq!(already.code(), Some(ErrorCode::WorkspaceAlreadyRunning));
    client
        .post(
            &format!("/v1/sandboxes/pause/workspaces/app/jobs/{tick_job}/cancel"),
            Some(&json!({})),
        )
        .expect("cancel tick");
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
        .post("/v1/sandboxes/pause/workspaces/app/pause", Some(&json!({})))
        .expect("pause before destroy");
    client
        .delete("/v1/sandboxes/pause")
        .expect("destroy paused sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
