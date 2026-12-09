//! Daemon drain semantics.

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_drained_daemon_refuses_mutations_but_serves_reads() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-drain");
    let socket_dir = state_dir("enclave-int-drain-socket");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .wait_ready(std::time::Duration::from_secs(10))
        .expect("wait for readiness");
    assert_eq!(
        client
            .get("/v1/daemon/wait-ready?timeout_ms=100")
            .expect("wait-ready")["ready"],
        true
    );

    let drained = client
        .post("/v1/daemon/drain", Some(&json!({ "timeout_ms": 1000 })))
        .expect("drain");
    assert_eq!(drained["draining"], true);

    let blocked = client
        .post("/v1/sandboxes/blocked/start", Some(&json!({})))
        .expect_err("a draining daemon must reject mutations");
    assert_eq!(blocked.code(), Some(ErrorCode::DaemonDraining));
    assert!(client.get("/v1/sandboxes").expect("reads").is_array());
    assert_eq!(
        client.get("/v1/daemon/health").expect("health")["state"],
        "draining"
    );
    let waiting = client
        .get("/v1/daemon/wait-ready?timeout_ms=100")
        .expect_err("wait-ready must report a draining daemon");
    assert_eq!(waiting.code(), Some(ErrorCode::DaemonDraining));
    client
        .post("/v1/daemon/drain", Some(&json!({ "timeout_ms": 100 })))
        .expect("draining again must wait, not fail");
    client
        .post("/v1/daemon/log-level", Some(&json!({ "filter": "info" })))
        .expect("log level must stay adjustable while draining");

    client
        .post("/v1/daemon/stop", None)
        .expect("stop daemon through v1");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while socket_dir.join("manager.sock").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
