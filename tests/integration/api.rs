//! The v1 HTTP control API against a live daemon.

use enclave_client::Client;
use enclave_protocol::http::Method;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_ensures_executes_and_replays_idempotently() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-api");
    let socket_dir = state_dir("enclave-int-api-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));

    let sandbox = client
        .put(
            "/v1/sandboxes/api-test",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    assert_eq!(sandbox["changed"], true);
    let sandbox_id = sandbox["sandbox"]["id"]
        .as_str()
        .expect("sandbox id")
        .to_string();

    let workspace = client
        .put(
            "/v1/sandboxes/api-test/workspaces/app",
            Some(&json!({
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("ensure workspace");
    assert_eq!(workspace["changes"][0]["applied"], "create");
    assert_eq!(workspace["workspace"]["status"], "running");

    let result = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "echo api-live"],
                "cwd": "/home"
            })),
        )
        .expect("exec");
    assert_eq!(result["exit_code"], 0);
    assert!(result["stdout"]
        .as_str()
        .unwrap_or_default()
        .contains("api-live"));

    let status = client
        .get("/v1/sandboxes/api-test/workspaces/app/status")
        .expect("status");
    assert_eq!(status["status"], "running");
    assert_eq!(status["limits"]["memory_bytes"], 256 * 1024 * 1024);

    let cli = daemon.cli(&["--json", "workspace", "status", "api-test", "app"]);
    assert!(cli.status.success(), "cli json status failed: {cli:?}");
    let envelope: serde_json::Value =
        serde_json::from_slice(&cli.stdout).expect("one JSON envelope");
    assert_eq!(envelope["schema_version"], 1);
    assert_eq!(envelope["data"]["status"], "running");

    let missing = daemon.cli(&["--json", "workspace", "status", "api-test", "missing"]);
    assert_eq!(missing.status.code(), Some(4));
    let envelope: serde_json::Value =
        serde_json::from_slice(&missing.stdout).expect("one JSON envelope");
    assert_eq!(envelope["error"]["code"], "WORKSPACE_NOT_FOUND");

    let operations = client.get("/v1/operations?limit=10").expect("operations");
    assert!(
        operations
            .as_array()
            .expect("operation list")
            .iter()
            .any(|operation| operation["kind"] == "workspace.start"),
        "the lifecycle journal is visible through the API"
    );

    let first = client
        .request(
            Method::Post,
            "/v1/sandboxes/api-test/start",
            Some(&json!({})),
            Some("api-idempotency"),
        )
        .expect("idempotent start");
    let replay = client
        .request(
            Method::Post,
            "/v1/sandboxes/api-test/start",
            Some(&json!({})),
            Some("api-idempotency"),
        )
        .expect("replayed start");
    assert_eq!(first, replay);

    client
        .delete(&format!("/v1/sandboxes/{sandbox_id}"))
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
