use super::*;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_verifies_and_exports_audit() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-verifies_and_exports_audit");
    ensure_app(&client);
    let audit = client.get("/v1/audit/verify").expect("audit verify");
    assert_eq!(audit["ok"], true);
    let export = client
        .get_text("/v1/audit/export")
        .expect("audit export endpoint");
    assert!(export
        .lines()
        .all(|line| { serde_json::from_str::<serde_json::Value>(line).is_ok() }));
    let export_path = state.join("audit-export.jsonl");
    daemon
        .cli(&[
            "audit",
            "export",
            "--output",
            export_path.to_str().expect("export path"),
        ])
        .status
        .success()
        .then_some(())
        .expect("audit export");
    let exported = std::fs::read_to_string(&export_path).expect("read audit export");
    assert!(exported
        .lines()
        .all(|line| { serde_json::from_str::<serde_json::Value>(line).is_ok() }));
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
