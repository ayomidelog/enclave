//! Building declarative templates and instantiating them.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn builds_a_declarative_template_and_instantiates_it() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-template-build");
    let socket_dir = state_dir("enclave-int-template-build-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/build",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let base = r#"
[template]
name = "base"
version = "1.0.0"
description = "base image"

[template.workspace]
limits = { memory_mb = 256, max_procs = 64 }
setup = ["printf base > /home/base-marker"]
"#;
    let built = client
        .post(
            "/v1/templates/build",
            Some(&json!({ "sandbox": "build", "template": base })),
        )
        .expect("build base template");
    assert_eq!(built["name"], "base");
    assert_eq!(built["version"], "1.0.0");
    assert_eq!(
        built["provenance"]["setup"][0],
        "printf base > /home/base-marker"
    );

    let child = r#"
[template]
name = "child"
version = "1.1.0"
extends = "base@^1"

[template.workspace]
limits = { memory_mb = 384 }
env = { TEMPLATE_MARK = "child" }
setup = ["printf %s \"$TEMPLATE_MARK\" > /home/child-marker"]
seed = { from_snapshot = "base@^1" }
"#;
    let built = client
        .post(
            "/v1/templates/build",
            Some(&json!({ "sandbox": "build", "template": child })),
        )
        .expect("build child template");
    assert_eq!(built["provenance"]["bases"][0], "base@1.0.0");

    client
        .post(
            "/v1/templates/child/1.1.0/instantiate",
            Some(&json!({ "sandbox": "build", "workspace": "from-child" })),
        )
        .expect("instantiate child");
    assert_eq!(
        client
            .read_file("build", "from-child", "/home/base-marker")
            .expect("base marker"),
        b"base"
    );
    assert_eq!(
        client
            .read_file("build", "from-child", "/home/child-marker")
            .expect("child marker"),
        b"child"
    );
    let metadata =
        enclave::workspace::workspace_metadata(&state, "build", "from-child").expect("metadata");
    assert_eq!(metadata.limits.memory_bytes, Some(384 * 1024 * 1024));

    client
        .delete("/v1/sandboxes/build")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
