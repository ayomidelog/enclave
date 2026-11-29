//! Policy plugin permissions, limits, and fail-closed manifests.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_plugin_runs_with_declared_network_and_resource_limits() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-permissions");
    let socket_dir = state_dir("enclave-int-plugin-permissions-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/limited");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("check.sh");
    fs::write(
        &script,
        r#"#!/bin/bash
read line
limit=$(ulimit -v)
if [ "$limit" != "65536" ]; then
  printf '%s\n' "{\"result\":{\"decision\":\"deny\",\"message\":\"memory limit was $limit\"}}"
  exit 0
fi
if timeout 1 bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null; then
  printf '%s\n' '{"result":{"decision":"deny","message":"network was reachable"}}'
else
  printf '%s\n' '{"result":{"decision":"allow"}}'
fi
"#,
    )
    .expect("plugin script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"limited-policy\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"/bin/bash\"\nargs = [\"{}\"]\ntimeout_secs = 5\n\n[plugin.permissions]\nnetwork = false\nmax_memory_mb = 64\nmax_cpu_seconds = 2\nmax_processes = 64\nmax_open_files = 32\n",
            script.display()
        ),
    )
    .expect("plugin manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/plugin-permissions",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/plugin-permissions/workspaces/app",
            Some(&json!({})),
        )
        .expect("plugin must allow under its declared limits");

    let plugins = client.get("/v1/plugins").expect("plugins");
    assert_eq!(plugins[0]["permissions"]["network"], false);
    assert_eq!(plugins[0]["permissions"]["max_memory_mb"], 64);
    assert_eq!(plugins[0]["permissions"]["max_cpu_seconds"], 2);
    let cli = daemon.cli(&["plugin", "list"]);
    assert!(cli.status.success(), "{cli:?}");
    let rendered = String::from_utf8_lossy(&cli.stdout);
    assert!(rendered.contains("network=false"), "{rendered}");
    assert!(rendered.contains("memory=64MiB"), "{rendered}");

    client
        .delete("/v1/sandboxes/plugin-permissions")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn an_unknown_permission_denies_the_plugin_before_it_runs() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-bad-permissions");
    let socket_dir = state_dir("enclave-int-plugin-bad-permissions-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/bad");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let marker = state.join("plugin-ran");
    let script = plugin_dir.join("bad.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nread line\ntouch '{}'\nprintf '%s\\n' '{{\"result\":{{\"decision\":\"allow\"}}}}'\n",
            marker.display()
        ),
    )
    .expect("plugin script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"bad-policy\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"{}\"\ntimeout_secs = 5\n\n[plugin.permissions]\nnetwork = false\nhost_mounts = true\n",
            script.display()
        ),
    )
    .expect("plugin manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/plugin-bad",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    let denied = client
        .put("/v1/sandboxes/plugin-bad/workspaces/app", Some(&json!({})))
        .expect_err("unknown permission must fail closed");
    assert!(
        !marker.exists(),
        "the plugin must not run when its manifest is invalid"
    );
    assert!(
        client.get("/v1/plugins").is_err(),
        "an invalid plugin must fail plugin discovery: {denied}"
    );

    client
        .delete("/v1/sandboxes/plugin-bad")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}
