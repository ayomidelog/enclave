//! Audit and event delivery to sink plugins.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn sink_plugins_receive_audit_and_event_records() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-sink");
    let socket_dir = state_dir("enclave-int-plugin-sink-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/sink-live");
    let data_dir = state.join("plugin-data/sink-live");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("sink.py");
    fs::write(
        &script,
        r#"import json
import os
import sys

data = sys.argv[1]
log = os.path.join(data, "received.jsonl")

for line in sys.stdin:
    if not line.strip():
        continue
    request = json.loads(line)
    method = request.get("method")
    params = request.get("params", {})
    if method == "plugin.hello":
        result = {"protocol": 1}
    elif method in ("sink.audit", "sink.event"):
        with open(log, "a") as handle:
            handle.write(json.dumps({"method": method, "params": params}) + "\n")
        result = {}
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "error": {"message": f"unknown method {method}"}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
"#,
    )
    .expect("script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"sink-live\"\nversion = \"0.1.0\"\nkind = \"sink\"\nmode = \"long_lived\"\nsinks = [\"audit\", \"events\"]\ncommand = \"/usr/bin/python3\"\nargs = [\"-B\", \"{}\", \"{}\"]\ntimeout_secs = 10\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 256\n",
            script.display(),
            data_dir.display()
        ),
    )
    .expect("manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/sink-test",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let log = data_dir.join("received.jsonl");
    let deadline = Instant::now() + Duration::from_secs(10);
    let records = loop {
        let received = fs::read_to_string(&log).unwrap_or_default();
        let records = received
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .collect::<Vec<_>>();
        let has_audit = records.iter().any(|record| {
            record["method"] == "sink.audit"
                && record["params"]["entry"]["action"] == "sandbox.ensure"
        });
        let has_event = records.iter().any(|record| {
            record["method"] == "sink.event"
                && record["params"]["event"]["type"] == "operation_started"
        });
        if has_audit && has_event {
            break records;
        }
        assert!(
            Instant::now() < deadline,
            "sink did not receive audit and event records: {received}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(!records.is_empty());
    client
        .delete("/v1/sandboxes/sink-test")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}
