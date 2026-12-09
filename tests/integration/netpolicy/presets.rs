use serde_json::json;

use super::super::support::{exec_in, workspace_dir_in_state, Fixture, FAKE_NAME};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn netpolicy_presets_set_and_report_drift() {
    if !super::super::support::root_only() {
        return;
    }
    let fx = Fixture::boot("netpolicy-presets");
    let client = &fx.client;
    let state = &fx.state;
    let _server_ip = fx.server_ip.clone();
    let _app_ip = fx.app_ip.clone();
    let _app_pid = fx.app_pid;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Setting by preset name records provenance and enforces.
        let report: serde_json::Value = client
            .put(
                "/v1/sandboxes/netpol/workspaces/app/network",
                Some(&json!({ "preset": "none" })),
            )
            .expect("set preset");
        assert_eq!(report["generation"], 1);
        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(workspace_dir_in_state(state, "app").join("netpolicy.json"))
                .expect("read doc"),
        )
        .expect("parse doc");
        assert_eq!(doc["preset"]["name"], "none");
        assert_eq!(doc["preset"]["version"], 1);
        let (preset_ok, _) = exec_in(client, "app", &["busybox", "nslookup", FAKE_NAME]);
        assert!(!preset_ok, "preset none must deny");

        // A preset that moved under the document reports drift on the
        // show path. Rewriting the recorded version simulates the
        // preset shipping newer contents than the document holds.
        let doc_path = workspace_dir_in_state(state, "app").join("netpolicy.json");
        let mut edited: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&doc_path).expect("read doc"))
                .expect("parse doc");
        edited["preset"]["version"] = serde_json::json!(0);
        std::fs::write(
            &doc_path,
            serde_json::to_string_pretty(&edited).expect("render"),
        )
        .expect("write doc");
        let shown: serde_json::Value = client
            .get("/v1/sandboxes/netpol/workspaces/app/network")
            .expect("show network");
        assert_eq!(shown["preset_drift"]["name"], "none");
        assert_eq!(shown["preset_drift"]["applied_version"], 0);
        assert_eq!(shown["preset_drift"]["current_version"], 1);
    }));
    fx.teardown(result);
}
