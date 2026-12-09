//! Plugin configuration validated against a declared schema.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn plugin_config_is_validated_and_delivered() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-config");
    let socket_dir = state_dir("enclave-int-plugin-config-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/configured");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let schema = plugin_dir.join("schema.json");
    fs::write(
        &schema,
        r#"{"type":"object","required":["level"],"properties":{"level":{"type":"string","enum":["info","debug"]}}}"#,
    )
    .expect("schema");
    let script = plugin_dir.join("check.sh");
    fs::write(
        &script,
        "#!/bin/sh\nread line\nprintf '%s\\n' '{\"result\":{\"decision\":\"allow\"}}'\n",
    )
    .expect("script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"configured\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"{}\"\nconfig_schema = \"schema.json\"\ntimeout_secs = 5\n",
            script.display()
        ),
    )
    .expect("manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    let set = client
        .put(
            "/v1/plugins/configured/config",
            Some(&json!({ "level": "info" })),
        )
        .expect("set config");
    assert_eq!(set["config"]["level"], "info");

    let bad = client.put(
        "/v1/plugins/configured/config",
        Some(&json!({ "level": "trace" })),
    );
    assert!(bad.is_err(), "invalid config must be rejected");

    let get = client
        .get("/v1/plugins/configured/config")
        .expect("get config");
    assert_eq!(get["config"]["level"], "info");

    client.delete("/v1/sandboxes").ok();
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
