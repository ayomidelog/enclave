//! Stats snapshots carry every specified block, and sampling cost stays flat.

use std::time::{Duration, Instant};

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn stats_snapshots_have_every_specified_block() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-stats-shape");
    let socket_dir = state_dir("enclave-int-stats-shape-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/shaped",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/shaped/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");

    // The second sample has a CPU baseline; the first only seeds it.
    client
        .get("/v1/sandboxes/shaped/workspaces/app/stats")
        .expect("first sample");
    let report = client
        .get("/v1/sandboxes/shaped/workspaces/app/stats")
        .expect("workspace stats");
    for block in [
        "cpu",
        "memory",
        "disk",
        "pids",
        "io",
        "network",
        "lifecycle",
    ] {
        assert!(
            report[block].is_object(),
            "missing stats block {block}: {report}"
        );
    }
    assert!(report["cpu"]["usage_usec"].is_number(), "{report}");
    assert!(report["cpu"]["percent"].is_number(), "{report}");
    assert!(report["memory"]["current_bytes"].is_number(), "{report}");
    assert!(report["disk"]["used_bytes"].is_number(), "{report}");
    assert!(
        report["pids"]["process_count"].as_u64().unwrap_or(0) > 0,
        "{report}"
    );
    assert_eq!(report["lifecycle"]["state"], "running");
    assert_eq!(report["lifecycle"]["keep_running"], false);

    let aggregate = client.get("/v1/stats").expect("aggregate stats");
    assert_eq!(aggregate["count"], 1);
    for block in ["cpu", "memory", "disk", "pids", "io", "network"] {
        assert!(
            aggregate[block].is_object(),
            "missing aggregate block {block}: {aggregate}"
        );
    }
    assert_eq!(aggregate["items"].as_array().map(Vec::len), Some(1));

    client
        .delete("/v1/sandboxes/shaped")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn sampling_five_workspaces_takes_well_under_a_second() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-stats-sampling");
    let socket_dir = state_dir("enclave-int-stats-sampling-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/many",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    for index in 0..5 {
        client
            .put(
                &format!("/v1/sandboxes/many/workspaces/app-{index}"),
                Some(&json!({ "start": true })),
            )
            .expect("ensure workspace");
    }

    client.get("/v1/stats").expect("warm the baselines");
    let started = Instant::now();
    let aggregate = client.get("/v1/stats").expect("timed sample");
    let elapsed = started.elapsed();
    assert_eq!(aggregate["count"], 5);
    assert!(
        elapsed < Duration::from_secs(1),
        "sampling 5 workspaces took {elapsed:?}"
    );

    client
        .delete("/v1/sandboxes/many")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
