//! Pre/post lifecycle hooks for workspace operations.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn lifecycle_plugins_observe_and_can_deny_workspace_operations() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-lifecycle");
    let socket_dir = state_dir("enclave-int-plugin-lifecycle-socket");
    prepare_cached_rootfs(&state, "bookworm");

    let hooks = [
        "pre_start",
        "post_start",
        "pre_stop",
        "post_stop",
        "pre_snapshot",
        "post_snapshot",
        "pre_restore",
        "post_restore",
        "pre_clone",
        "post_clone",
        "pre_destroy",
        "post_destroy",
    ];
    let recorder_dir = state.join("plugins/lifecycle-recorder");
    let recorder_data = state.join("plugin-data/lifecycle-recorder");
    fs::create_dir_all(&recorder_dir).expect("recorder dir");
    let recorder = recorder_dir.join("record.py");
    fs::write(
        &recorder,
        r#"import json
import os
import sys

data = sys.argv[1]
log = os.path.join(data, "calls.jsonl")

line = sys.stdin.readline()
request = json.loads(line)
with open(log, "a") as handle:
    handle.write(json.dumps({"method": request.get("method"), "params": request.get("params", {})}) + "\n")
print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {"decision": "allow"}}), flush=True)
"#,
    )
    .expect("recorder script");
    fs::set_permissions(&recorder, fs::Permissions::from_mode(0o755)).expect("recorder chmod");
    fs::write(
        recorder_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"lifecycle-recorder\"\nversion = \"0.1.0\"\nkind = \"lifecycle\"\nmode = \"oneshot\"\nhooks = [{}]\ncommand = \"/usr/bin/python3\"\nargs = [\"-B\", \"{}\", \"{}\"]\ntimeout_secs = 10\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 256\n",
            hooks
                .iter()
                .map(|hook| format!("\"{hook}\""))
                .collect::<Vec<_>>()
                .join(", "),
            recorder.display(),
            recorder_data.display()
        ),
    )
    .expect("recorder manifest");

    let denier_dir = state.join("plugins/lifecycle-denier");
    fs::create_dir_all(&denier_dir).expect("denier dir");
    let denier = denier_dir.join("deny.sh");
    fs::write(
        &denier,
        "#!/bin/sh\nread line\nprintf '%s\\n' '{\"result\":{\"decision\":\"deny\",\"message\":\"destroy denied by test\"}}'\n",
    )
    .expect("denier script");
    fs::set_permissions(&denier, fs::Permissions::from_mode(0o755)).expect("denier chmod");
    fs::write(
        denier_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"lifecycle-denier\"\nversion = \"0.1.0\"\nkind = \"lifecycle\"\nmode = \"oneshot\"\nhooks = [\"pre_destroy\"]\ncommand = \"{}\"\ntimeout_secs = 5\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 64\n",
            denier.display()
        ),
    )
    .expect("denier manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/lifecycle",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/lifecycle/workspaces/app",
            Some(&json!({
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("ensure workspace");
    client
        .post(
            "/v1/sandboxes/lifecycle/workspaces/app/stop",
            Some(&json!({})),
        )
        .expect("stop workspace");
    client
        .post(
            "/v1/sandboxes/lifecycle/workspaces/app/start",
            Some(&json!({})),
        )
        .expect("start workspace");
    client
        .post(
            "/v1/sandboxes/lifecycle/workspaces/app/snapshots",
            Some(&json!({ "name": "hooked" })),
        )
        .expect("snapshot");
    client
        .post(
            "/v1/sandboxes/lifecycle/workspaces/app/snapshots/hooked/restore",
            Some(&json!({ "snapshot": "hooked" })),
        )
        .expect("restore");
    client
        .post(
            "/v1/sandboxes/lifecycle/workspaces/app/clone",
            Some(&json!({ "as": "copy" })),
        )
        .expect("clone");
    let denied = client
        .delete("/v1/sandboxes/lifecycle/workspaces/app")
        .expect_err("pre_destroy denial must abort the destroy");
    assert_eq!(denied.code(), Some(ErrorCode::PolicyDenied));
    client
        .post("/v1/plugins/lifecycle-denier/disable", Some(&json!({})))
        .expect("disable denier");
    client
        .delete("/v1/sandboxes/lifecycle/workspaces/app")
        .expect("destroy after disabling the denier");
    client
        .delete("/v1/sandboxes/lifecycle/workspaces/copy")
        .expect("destroy clone");
    client
        .delete("/v1/sandboxes/lifecycle")
        .expect("destroy sandbox");

    let calls = recorder_data.join("calls.jsonl");
    let deadline = Instant::now() + Duration::from_secs(10);
    let records = loop {
        let raw = fs::read_to_string(&calls).unwrap_or_default();
        let records = raw
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .collect::<Vec<_>>();
        let complete = hooks.iter().all(|hook| {
            records
                .iter()
                .any(|record| record["method"] == format!("hook.{hook}"))
        });
        if complete {
            break records;
        }
        assert!(Instant::now() < deadline, "missing lifecycle hooks: {raw}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(records
        .iter()
        .all(|record| record["params"]["project"] == "default"));
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}
