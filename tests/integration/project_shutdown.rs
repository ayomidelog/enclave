//! Project shutdown modes, budgets, leases, and daemon stop.

use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn shutdown_modes_stop_pause_report_and_repeat_idempotently() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-project-shutdown");
    let socket_dir = state_dir("enclave-int-project-shutdown-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    for sandbox in ["one", "two"] {
        client
            .put(
                &format!("/v1/sandboxes/{sandbox}"),
                Some(&json!({
                    "bootstrap_method": "cached_rootfs",
                    "suite": "bookworm"
                })),
            )
            .expect("ensure sandbox");
        client
            .put(
                &format!("/v1/sandboxes/{sandbox}/workspaces/app"),
                Some(&json!({ "start": true })),
            )
            .expect("ensure workspace");
    }

    let kept = client
        .post("/v1/project/shutdown", Some(&json!({ "mode": "keep" })))
        .expect("keep reports without acting");
    assert_eq!(kept["mode"], "keep");
    assert!(
        kept["results"]
            .as_array()
            .is_some_and(|results| results.len() == 4
                && results.iter().all(|entry| entry["state"] == "kept")),
        "{kept}"
    );
    assert_eq!(kept["remaining"].as_array().map(Vec::len), Some(0));
    let status = client
        .get("/v1/sandboxes/one/workspaces/app/status")
        .expect("workspace status");
    assert_eq!(status["status"], "running", "{status}");

    let paused = client
        .post("/v1/project/shutdown", Some(&json!({ "mode": "pause" })))
        .expect("pause the project");
    assert!(
        paused["results"].as_array().is_some_and(|results| results
            .iter()
            .filter(|entry| entry.get("workspace").is_some())
            .all(|entry| entry["state"] == "paused")),
        "{paused}"
    );
    let status = client
        .get("/v1/sandboxes/one/workspaces/app/status")
        .expect("workspace status");
    assert_eq!(status["status"], "paused", "{status}");

    let stopped = client
        .post("/v1/project/shutdown", Some(&json!({ "mode": "stop" })))
        .expect("stop the project");
    assert!(
        stopped["results"]
            .as_array()
            .is_some_and(|results| results.len() == 4
                && results.iter().all(|entry| entry["state"] == "stopped")),
        "{stopped}"
    );
    assert_eq!(stopped["remaining"].as_array().map(Vec::len), Some(0));

    let again = client
        .post("/v1/project/shutdown", Some(&json!({ "mode": "stop" })))
        .expect("shutdown repeats idempotently");
    assert!(
        again["results"].as_array().is_some_and(|results| results
            .iter()
            .all(|entry| entry["state"] == "already_stopped")),
        "{again}"
    );

    for sandbox in ["one", "two"] {
        client
            .delete(&format!("/v1/sandboxes/{sandbox}"))
            .expect("destroy sandbox");
    }
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn shutdown_honors_project_leases_and_reports_the_daemon_budget() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-project-shutdown-lease");
    let socket_dir = state_dir("enclave-int-project-shutdown-lease-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/held",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/held/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");

    let info = client.get("/v1/daemon").expect("daemon info");
    assert!(
        info["stop_budget_ms"].as_u64().unwrap_or(0) > 0,
        "the daemon must report its stop budget: {info}"
    );

    let lease = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "project": "default" },
                "holder": "shutdown-blocker",
                "ttl_ms": 400,
            })),
        )
        .expect("acquire project lease");
    assert_eq!(lease["best_effort"], true);
    let busy = client
        .post("/v1/project/shutdown", Some(&json!({ "mode": "stop" })))
        .expect_err("a project lease must block shutdown");
    assert_eq!(busy.code(), Some(ErrorCode::ProjectBusy), "{busy}");

    let done = client
        .post(
            "/v1/project/shutdown",
            Some(&json!({ "mode": "stop", "wait_for_leases_ms": 5000 })),
        )
        .expect("shutdown waits out the lease");
    assert_eq!(done["remaining"].as_array().map(Vec::len), Some(0));
    let status = client
        .get("/v1/sandboxes/held/workspaces/app/status")
        .expect("workspace status");
    assert_eq!(status["status"], "stopped", "{status}");

    client
        .delete("/v1/sandboxes/held")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn shutdown_without_wait_queues_an_operation() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-project-shutdown-async");
    let socket_dir = state_dir("enclave-int-project-shutdown-async-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/later",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/later/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");

    let queued = client
        .post(
            "/v1/project/shutdown",
            Some(&json!({ "mode": "stop", "wait": false })),
        )
        .expect("queue the shutdown");
    let operation_id = queued["operation_id"]
        .as_str()
        .expect("operation id")
        .to_string();
    let operation = client
        .get(&format!(
            "/v1/operations/{operation_id}/wait?timeout_ms=15000"
        ))
        .expect("wait for the shutdown");
    assert_eq!(operation["state"], "succeeded", "{operation}");
    let status = client
        .get("/v1/sandboxes/later/workspaces/app/status")
        .expect("workspace status");
    assert_eq!(status["status"], "stopped", "{status}");

    client
        .delete("/v1/sandboxes/later")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn shutdown_down_stops_the_daemon() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-project-shutdown-down");
    let socket_dir = state_dir("enclave-int-project-shutdown-down-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/final",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/final/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");

    let pid = daemon.pid();
    let done = client
        .post("/v1/project/shutdown", Some(&json!({ "mode": "down" })))
        .expect("shut the project down");
    assert_eq!(done["mode"], "down");
    assert_eq!(done["remaining"].as_array().map(Vec::len), Some(0));
    let deadline = Instant::now() + Duration::from_secs(15);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "mode down must stop the daemon"
    );

    // Down stops the daemon but leaves the sandbox mounted: it is live state a
    // restart reuses, not a leak. Release it before removing the tree so the
    // run leaves no mount behind.
    unmount_tree(&state);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn unmount_tree(state: &std::path::Path) {
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let prefix = state.to_string_lossy().into_owned();
    let mut points: Vec<&str> = mounts
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .filter(|point| point.starts_with(&prefix))
        .collect();
    points.sort_by_key(|point| std::cmp::Reverse(point.len()));
    for point in points {
        let raw = std::ffi::CString::new(point).expect("mountpoint");
        unsafe {
            libc::umount2(raw.as_ptr(), 0);
        }
    }
}
