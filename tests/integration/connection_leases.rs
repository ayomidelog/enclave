//! Connection-bound leases and on-release expiry.

use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_dropped_client_releases_its_lease_and_expiry_applies_on_release() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-connection-leases");
    let socket_dir = state_dir("enclave-int-connection-leases-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&["--sweep-interval-secs", "1"]);
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/lease",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    for workspace in ["dropme", "expire"] {
        client
            .put(
                &format!("/v1/sandboxes/lease/workspaces/{workspace}"),
                Some(&json!({})),
            )
            .expect("ensure workspace");
    }

    let bound = client
        .acquire_bound_lease(
            &json!({ "sandbox": "lease", "workspace": "dropme" }),
            "drop-client",
            60_000,
            &json!({ "workspaces": "keep" }),
        )
        .expect("acquire bound lease");
    let lease_id = bound.lease_id().to_string();
    let busy = client
        .post(
            "/v1/sandboxes/lease/workspaces/dropme/stop",
            Some(&json!({})),
        )
        .expect_err("the bound lease must block the stop");
    assert_eq!(busy.code(), Some(ErrorCode::SandboxBusy), "{busy}");

    drop(bound);
    wait_until(Duration::from_secs(5), || {
        let leases = client.get("/v1/leases").expect("list leases");
        !leases
            .as_array()
            .expect("lease list")
            .iter()
            .any(|lease| lease["lease_id"] == lease_id)
    });
    client
        .post(
            "/v1/sandboxes/lease/workspaces/dropme/stop",
            Some(&json!({})),
        )
        .expect("a released lease must permit teardown");

    let expired = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "lease", "workspace": "expire" },
                "holder": "expiry-client",
                "ttl_ms": 200,
                "on_release": { "workspaces": "stop" }
            })),
        )
        .expect("acquire expiring lease");
    let expired_id = expired["lease_id"].as_str().expect("lease id").to_string();
    wait_until(Duration::from_secs(6), || {
        client
            .get("/v1/sandboxes/lease/workspaces/expire/status")
            .map(|status| status["status"] == "stopped")
            .unwrap_or(false)
    });
    let leases = client.get("/v1/leases").expect("list leases");
    assert!(
        !leases
            .as_array()
            .expect("lease list")
            .iter()
            .any(|lease| lease["lease_id"] == expired_id),
        "{leases}"
    );

    client
        .delete("/v1/sandboxes/lease")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        assert!(Instant::now() < deadline, "condition was not met in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}
