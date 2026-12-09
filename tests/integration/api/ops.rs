use super::*;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_tracks_operations_and_logs() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-tracks_operations_and_logs");
    ensure_app(&client);
    let operation = client
        .get("/v1/operations?limit=1")
        .expect("operations")
        .as_array()
        .and_then(|operations| operations.first())
        .cloned()
        .expect("an operation");
    let operation_id = operation["operation_id"]
        .as_str()
        .expect("operation id")
        .to_string();
    let logs = client
        .get(&format!("/v1/operations/{operation_id}/logs"))
        .expect("operation logs");
    assert!(logs["logs"]
        .as_array()
        .expect("log lines")
        .iter()
        .any(|line| line["message"] == "lifecycle operation started"));
    let cli = daemon.cli(&["--json", "logs", "--operation", &operation_id]);
    assert!(
        cli.status.success(),
        "{}",
        String::from_utf8_lossy(&cli.stderr)
    );

    let operations = client.get("/v1/operations?limit=10").expect("operations");
    assert!(
        operations
            .as_array()
            .expect("operation list")
            .iter()
            .any(|operation| operation["kind"] == "workspace.start"),
        "the lifecycle journal is visible through the API"
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_runs_async_operations() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-runs_async_operations");
    ensure_app(&client);
    let accepted = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/stop?async=true",
            Some(&json!({})),
        )
        .expect("async stop");
    assert_eq!(accepted["state"], "queued");
    let async_id = accepted["operation_id"]
        .as_str()
        .expect("async operation id")
        .to_string();
    let finished = client
        .get(&format!("/v1/operations/{async_id}/wait?timeout_ms=10000"))
        .expect("wait for async stop");
    assert_eq!(finished["state"], "succeeded", "{finished}");
    assert_eq!(
        client
            .get("/v1/sandboxes/api-test/workspaces/app/status")
            .expect("async stop status")["status"],
        "stopped"
    );
    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/start",
            Some(&json!({})),
        )
        .expect("restart after async stop");
    let invalid_async = client.get("/v1/daemon?async=true");
    assert_eq!(
        invalid_async
            .expect_err("read routes cannot be async")
            .code(),
        Some(ErrorCode::InvalidArgument)
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_replays_idempotent_requests() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-replays_idempotent_requests");
    ensure_app(&client);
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
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
