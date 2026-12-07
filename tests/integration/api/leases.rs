use super::*;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_enforces_leases() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-enforces_leases");
    ensure_app(&client);
    let lease = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "api-test", "workspace": "app" },
                "holder": "integration",
                "ttl_ms": 60000,
                "on_release": { "workspaces": "keep" }
            })),
        )
        .expect("acquire lease");
    let lease_id = lease["lease_id"].as_str().expect("lease id");
    let busy = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/stop",
            Some(&json!({})),
        )
        .expect_err("lease blocks stop");
    assert_eq!(busy.code(), Some(enclave_protocol::ErrorCode::SandboxBusy));
    let leases = daemon.cli(&["--json", "lease", "list"]);
    assert!(
        leases.status.success(),
        "{}",
        String::from_utf8_lossy(&leases.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&leases.stdout).expect("lease list envelope");
    assert!(envelope["data"]
        .as_array()
        .expect("lease list")
        .iter()
        .any(|lease| lease["lease_id"] == lease_id));
    daemon.cli_ok(&["--json", "lease", "revoke", lease_id]);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
