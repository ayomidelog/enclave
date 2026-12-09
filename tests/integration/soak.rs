//! Soak: cycle workspaces through create/exec/snapshot/destroy and prove the
//! daemon does not leak memory or file descriptors.
//!
//! Bounded for CI via SOAK_WORKSPACES (default 10) and SOAK_CYCLES (default
//! 3). The full 24-hour, 200-workspace soak runs the same binary with larger
//! values; the assertions are identical.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn workspaces() -> usize {
    std::env::var("SOAK_WORKSPACES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10)
        .clamp(1, 200)
}

fn cycles() -> usize {
    std::env::var("SOAK_CYCLES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3)
        .clamp(1, 1000)
}

struct Footprint {
    rss_kb: u64,
    fds: usize,
}

fn footprint(pid: u32) -> Footprint {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("daemon status");
    let rss_kb = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|entries| entries.count())
        .unwrap_or(0);
    Footprint { rss_kb, fds }
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn lifecycle_soak_holds_a_flat_footprint() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-soak");
    let socket_dir = state_dir("enclave-int-soak-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/soak",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let pid = daemon.pid();
    // Warm up once so lazy initialization does not count as growth.
    run_cycle(&client, 1, 0);
    let baseline = footprint(pid);
    eprintln!(
        "soak baseline: {} KiB RSS, {} fds",
        baseline.rss_kb, baseline.fds
    );

    for cycle in 0..cycles() {
        run_cycle(&client, workspaces(), cycle);
        let current = footprint(pid);
        eprintln!(
            "soak cycle {cycle}: {} KiB RSS, {} fds",
            current.rss_kb, current.fds
        );
        assert!(
            current.rss_kb <= baseline.rss_kb.saturating_add(50 * 1024),
            "RSS grew from {} to {} KiB by cycle {cycle}",
            baseline.rss_kb,
            current.rss_kb
        );
        assert!(
            current.fds <= baseline.fds.saturating_add(20),
            "FDs grew from {} to {} by cycle {cycle}",
            baseline.fds,
            current.fds
        );
    }

    client
        .delete("/v1/sandboxes/soak")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn run_cycle(client: &Client, count: usize, cycle: usize) {
    for index in 0..count {
        let name = format!("soak-{cycle}-{index}");
        client
            .put(
                &format!("/v1/sandboxes/soak/workspaces/{name}"),
                Some(&json!({})),
            )
            .expect("ensure workspace");
        client
            .post(
                &format!("/v1/sandboxes/soak/workspaces/{name}/exec"),
                Some(&json!({ "argv": ["/bin/sh", "-c", "echo ok"], "cwd": "/home" })),
            )
            .expect("exec");
        if index == 0 {
            client
                .post(
                    &format!("/v1/sandboxes/soak/workspaces/{name}/snapshots"),
                    Some(&json!({ "name": format!("soak-{cycle}") })),
                )
                .expect("snapshot");
        }
    }
    for index in 0..count {
        let name = format!("soak-{cycle}-{index}");
        client
            .delete(&format!("/v1/sandboxes/soak/workspaces/{name}"))
            .expect("destroy workspace");
    }
}
