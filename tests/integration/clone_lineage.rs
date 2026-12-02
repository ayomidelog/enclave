//! Clone lineage and fan-out rollback.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn clones_record_lineage_and_roll_back_partial_fan_out() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-clone-lineage");
    let socket_dir = state_dir("enclave-int-clone-lineage-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/clone",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/clone/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    client
        .write_file("clone", "app", "/home/marker", b"source", true)
        .expect("write marker");

    let cloned = client
        .post(
            "/v1/sandboxes/clone/workspaces/app/clone",
            Some(&json!({ "as": "copy1" })),
        )
        .expect("clone");
    assert_eq!(cloned["cloned"][0]["name"], "copy1");
    assert_eq!(
        client
            .read_file("clone", "copy1", "/home/marker")
            .expect("cloned marker"),
        b"source"
    );
    let metadata =
        enclave::workspace::workspace_metadata(&state, "clone", "copy1").expect("metadata");
    let lineage = metadata.cloned_from.expect("clone lineage");
    assert_eq!(lineage.sandbox_id, metadata.sandbox_id);
    assert!(lineage.snapshot.is_some());

    // A fan-out that hits an existing name rolls back the successful clones.
    client
        .put("/v1/sandboxes/clone/workspaces/app-2", Some(&json!({})))
        .expect("conflicting workspace");
    let failed = client
        .post(
            "/v1/sandboxes/clone/workspaces/app/clone",
            Some(&json!({ "as": "app", "count": 2 })),
        )
        .expect_err("fan-out conflict must fail");
    assert!(failed.to_string().contains("already exists"));
    assert!(
        client.get("/v1/sandboxes/clone/workspaces/app-1").is_err(),
        "partial clones must be rolled back"
    );

    client
        .delete("/v1/sandboxes/clone/workspaces/copy1")
        .expect("destroy clone");
    client
        .delete("/v1/sandboxes/clone/workspaces/app-2")
        .expect("destroy conflicting");
    client
        .delete("/v1/sandboxes/clone/workspaces/app")
        .expect("destroy source");
    client
        .delete("/v1/sandboxes/clone")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
