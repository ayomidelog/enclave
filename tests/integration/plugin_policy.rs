//! Out-of-process policy hooks on workspace start.

use std::fs;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_policy_plugin_can_deny_a_workspace_start() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin");
    let socket_dir = state_dir("enclave-int-plugin-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/test");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("deny.sh");
    fs::write(
        &script,
        "#!/bin/sh\nread line\ncase \"$line\" in\n  *'\"name\":\"blocked\"'*) printf '%s\\n' '{\"result\":{\"decision\":\"deny\",\"message\":\"blocked\"}}' ;;\n  *) printf '%s\\n' '{\"result\":{\"decision\":\"allow\"}}' ;;\nesac\n",
    )
    .expect("plugin script");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"test-policy\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"{}\"\ntimeout_secs = 5\n",
            script.display()
        ),
    )
    .expect("plugin manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/plugin-test",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let blocked = client
        .put(
            "/v1/sandboxes/plugin-test/workspaces/blocked",
            Some(&json!({})),
        )
        .expect_err("plugin must deny");
    assert_eq!(
        blocked.code(),
        Some(enclave_protocol::ErrorCode::PolicyDenied)
    );

    client
        .put(
            "/v1/sandboxes/plugin-test/workspaces/allowed",
            Some(&json!({})),
        )
        .expect("plugin must allow");

    let plugins = client.get("/v1/plugins").expect("plugins");
    assert_eq!(plugins[0]["name"], "test-policy");

    client
        .delete("/v1/sandboxes/plugin-test")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}
