use super::*;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_cli_speaks_json_envelopes() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-cli_speaks_json_envelopes");
    ensure_app(&client);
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
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
