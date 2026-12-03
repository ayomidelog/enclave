//! Ephemeral daemons release everything and remove their state on stop.

use std::time::{Duration, Instant};

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn ephemeral_stop_releases_mounts_and_removes_state() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-ephemeral-stop");
    let socket_dir = state_dir("enclave-int-ephemeral-stop-socket");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&["--ephemeral"]);
    prepare_cached_rootfs(&state, "bookworm");
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/eph",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("sandbox");
    client
        .put(
            "/v1/sandboxes/eph/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("workspace");

    let pid = daemon.pid();
    daemon.cli_ok(&["daemon", "stop"]);
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "daemon pid {pid} did not exit after stop"
    );
    assert!(
        !state.exists(),
        "ephemeral state {} was not removed",
        state.display()
    );
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    let state = state.to_string_lossy().into_owned();
    assert!(
        !mounts.lines().any(|line| line.contains(&state)),
        "mounts still reference the removed state"
    );
    let _ = std::fs::remove_dir_all(socket_dir);
}
