//! Plugin failure behavior under kill and allow-with-patch admission.
//!
//! A policy plugin killed mid-call must produce a deterministic outcome —
//! fail-closed aborts the start with PLUGIN_UNAVAILABLE while the daemon
//! stays alive — and a later start must succeed. A separate plugin proves
//! allow-with-patch lands on the started workspace's cgroup.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn write_plugin(state: &std::path::Path, name: &str, script_body: &str) {
    let plugin_dir = state.join(format!("plugins/{name}"));
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("hook.sh");
    fs::write(&script, script_body).expect("plugin script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"{name}\"\nversion = \"0.1.0\"\nkind = \"policy\"\nmode = \"long_lived\"\ncommand = \"{}\"\ntimeout_secs = 25\n",
            script.display()
        ),
    )
    .expect("plugin manifest");
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn killing_a_policy_plugin_mid_call_fails_closed_and_recovers() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-kill");
    let socket_dir = state_dir("enclave-int-plugin-kill-socket");
    prepare_cached_rootfs(&state, "bookworm");
    write_plugin(
        &state,
        "sleeper",
        "#!/usr/bin/python3\nimport json, sys, time\nfor line in sys.stdin:\n    if not line.strip():\n        continue\n    request = json.loads(line)\n    if request.get(\"method\") == \"plugin.hello\":\n        result = {\"protocol\": 1}\n    else:\n        time.sleep(20)\n        result = {\"decision\": \"allow\"}\n    print(json.dumps({\"jsonrpc\": \"2.0\", \"id\": request[\"id\"], \"result\": result}), flush=True)\n",
    );
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/plugkill",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let socket = socket_dir.join("manager.sock");
    let worker = std::thread::spawn(move || {
        Client::new(socket).put("/v1/sandboxes/plugkill/workspaces/app", Some(&json!({})))
    });
    let script = state
        .join("plugins/sleeper/hook.sh")
        .to_string_lossy()
        .into_owned();
    let killed = wait_and_kill(&script, Duration::from_secs(15));
    assert!(killed, "plugin process never appeared");
    let outcome = worker.join().expect("worker");
    let error = outcome.expect_err("fail-closed start must fail");
    assert_eq!(
        error.code(),
        Some(enclave_protocol::ErrorCode::PluginUnavailable),
        "{error:?}"
    );
    let info: serde_json::Value = client.get("/v1/daemon").expect("daemon alive");
    assert!(info["daemon_version"].is_string());

    // The supervisor restarts the plugin on demand; retry until the restart
    // window passes. The sleeper answers after 20s, inside the call timeout.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        match client.put("/v1/sandboxes/plugkill/workspaces/app", Some(&json!({}))) {
            Ok(_) => break,
            Err(error) if std::time::Instant::now() < deadline => {
                eprintln!("retrying after {error:?}");
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(error) => panic!("retry succeeds: {error:?}"),
        }
    }

    client
        .delete("/v1/sandboxes/plugkill")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

fn wait_and_kill(script: &str, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        let output = std::process::Command::new("pgrep")
            .arg("-f")
            .arg(script)
            .output()
            .expect("pgrep");
        let pids: Vec<i32> = String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .filter_map(|pid| pid.parse().ok())
            .collect();
        if !pids.is_empty() {
            // Let the call land before killing so the failure is mid-call.
            std::thread::sleep(Duration::from_millis(500));
            for pid in pids {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn allow_with_patch_sets_the_workspace_memory_cap() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-patch");
    let socket_dir = state_dir("enclave-int-plugin-patch-socket");
    prepare_cached_rootfs(&state, "bookworm");
    write_plugin(
        &state,
        "capper",
        "#!/usr/bin/python3\nimport json, sys\nfor line in sys.stdin:\n    if not line.strip():\n        continue\n    request = json.loads(line)\n    if request.get(\"method\") == \"plugin.hello\":\n        result = {\"protocol\": 1}\n    else:\n        result = {\"decision\": \"allow\", \"patch\": [{\"op\": \"replace\", \"path\": \"/limits/memory_bytes\", \"value\": 268435456}]}\n    print(json.dumps({\"jsonrpc\": \"2.0\", \"id\": request[\"id\"], \"result\": result}), flush=True)\n",
    );
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/plugpatch",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/plugpatch/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let runtime: serde_json::Value = client
        .get("/v1/sandboxes/plugpatch/workspaces/app/runtime")
        .expect("runtime");
    let cgroup = runtime["cgroup_path"].as_str().expect("cgroup path");
    let cap = fs::read_to_string(format!("{cgroup}/memory.max"))
        .expect("memory cap")
        .trim()
        .to_string();
    assert_eq!(cap, "268435456", "patched memory cap must land");

    client
        .delete("/v1/sandboxes/plugpatch")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}
