//! Project network ceilings and policy-change audit digests.
//!
//! An admin ceiling forbids broad policies with a typed denial, and every
//! applied change lands in the audit log with before/after content digests.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn ceilings_forbid_broad_policies_and_changes_are_audited() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-network-ceiling");
    let socket_dir = state_dir("enclave-int-network-ceiling-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/fence",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/fence/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    client
        .put(
            "/v1/projects/default/ceiling",
            Some(&json!({
                "denied_presets": ["internet", "host-bridge"],
                "deny_default_allow": true,
            })),
        )
        .expect("set ceiling");
    let ceiling: serde_json::Value = client
        .get("/v1/projects/default/ceiling")
        .expect("show ceiling");
    assert_eq!(ceiling["deny_default_allow"], true);

    let denied = client.put(
        "/v1/sandboxes/fence/workspaces/app/network",
        Some(&json!({ "network": { "preset": "internet" } })),
    );
    let error = denied.expect_err("internet preset must be denied");
    assert_eq!(
        error.code(),
        Some(enclave_protocol::ErrorCode::PolicyDenied),
        "ceiling breach must be POLICY_DENIED: {error:?}"
    );

    client
        .put(
            "/v1/sandboxes/fence/workspaces/app/network",
            Some(&json!({ "network": {
                "preset": "none",
                "default": "deny",
                "dns": { "mode": "none" },
            } })),
        )
        .expect("deny preset passes the ceiling");

    let audit: serde_json::Value = client
        .get("/v1/audit?action=workspace.network.set")
        .expect("audit entries");
    let entry = audit
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .rev()
                .find(|entry| entry["target"] == "fence/app" && entry["result"] == "succeeded")
        })
        .expect("applied change is audited");
    let before = entry["details"]["policy_before"]
        .as_str()
        .unwrap_or_default();
    let after = entry["details"]["policy_after"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(before.len(), 64, "before digest must be sha256: {entry}");
    assert_eq!(after.len(), 64, "after digest must be sha256: {entry}");
    assert_ne!(before, after, "digests must differ across the change");

    client
        .put(
            "/v1/projects/default/ceiling",
            Some(&json!({"denied_presets": [], "deny_default_allow": false})),
        )
        .expect("open the ceiling");
    client
        .put(
            "/v1/sandboxes/fence/workspaces/app/network",
            Some(&json!({ "network": { "preset": "internet" } })),
        )
        .expect("internet allowed once the ceiling opens");

    client
        .delete("/v1/sandboxes/fence")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
