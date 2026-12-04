//! Plugin bootstrap end to end: the reference OCI plugin builds a sandbox
//! rootfs from a real registry image, and a workspace starts on it.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use base64::Engine;
use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges, namespaces, and registry network access"]
fn plugin_bootstrap_builds_a_startable_sandbox() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-bootstrap");
    let socket_dir = state_dir("enclave-int-plugin-bootstrap-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/plugins/bootstrap-oci");
    let plugin_dir = state.join("plugins/bootstrap-oci");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    fs::copy(example.join("oci.py"), plugin_dir.join("oci.py")).expect("plugin script");
    fs::set_permissions(plugin_dir.join("oci.py"), fs::Permissions::from_mode(0o755))
        .expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"bootstrap-oci\"\nversion = \"0.1.0\"\nkind = \"bootstrap\"\nmode = \"oneshot\"\ncommand = \"/usr/bin/python3\"\nargs = [\"-B\", \"{}\"]\ntimeout_secs = 300\nenabled = true\n\n[plugin.permissions]\nnetwork = true\n",
            plugin_dir.join("oci.py").display()
        ),
    )
    .expect("plugin manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/ocibox",
            Some(&json!({
                "bootstrap_method": "plugin:bootstrap-oci",
                "image": "alpine:3.19",
                "suite": "oci",
            })),
        )
        .expect("ensure sandbox from OCI image");
    client
        .put("/v1/sandboxes/ocibox/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let result: serde_json::Value = client
        .post(
            "/v1/sandboxes/ocibox/workspaces/app/exec",
            Some(&json!({ "argv": ["/bin/cat", "/etc/alpine-release"], "cwd": "/home" })),
        )
        .expect("exec");
    assert_eq!(result["exit_code"], 0);
    let stdout = base64::engine::general_purpose::STANDARD
        .decode(result["stdout_base64"].as_str().expect("stdout"))
        .expect("decode");
    assert!(
        String::from_utf8_lossy(&stdout).starts_with("3.19."),
        "alpine rootfs booted: {}",
        String::from_utf8_lossy(&stdout)
    );

    client
        .delete("/v1/sandboxes/ocibox")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}
