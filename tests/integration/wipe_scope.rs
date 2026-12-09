//! Wipe scoping: the current project by default, every project only with both flags.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn wipe_defaults_to_the_current_project() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-wipe-scope");
    let socket_dir = state_dir("enclave-int-wipe-scope-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");

    daemon.cli_ok(&["project", "shared", "create", "alpha"]);
    let default = Client::new(&socket).with_project("default");
    let alpha = Client::new(&socket).with_project("alpha");
    for (client, name) in [(&default, "w-default"), (&alpha, "w-alpha")] {
        client
            .put(
                &format!("/v1/sandboxes/{name}"),
                Some(&json!({
                    "bootstrap_method": "cached_rootfs",
                    "suite": "bookworm"
                })),
            )
            .expect("sandbox");
    }

    let scoped = daemon.cli(&["--json", "--yes", "wipe"]);
    assert!(
        scoped.status.success(),
        "scoped wipe failed: {}",
        String::from_utf8_lossy(&scoped.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&scoped.stdout).expect("wipe prints one envelope");
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(
        report["data"]["removed"].as_array().expect("removed").len(),
        1,
        "{report}"
    );
    assert!(
        report["data"]["errors"]
            .as_array()
            .expect("errors")
            .is_empty(),
        "{report}"
    );
    assert_eq!(
        alpha
            .get("/v1/sandboxes")
            .expect("alpha sandboxes")
            .as_array()
            .expect("list")
            .len(),
        1
    );

    let refused = daemon.cli(&["--yes", "wipe", "--all"]);
    assert_eq!(
        refused.status.code(),
        Some(8),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    daemon.cli_ok(&["--yes", "wipe", "--all", "--yes-i-mean-all"]);
    assert!(alpha
        .get("/v1/sandboxes")
        .expect("alpha sandboxes")
        .as_array()
        .expect("list")
        .is_empty());

    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
