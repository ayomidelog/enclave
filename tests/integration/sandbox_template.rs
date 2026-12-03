//! Sandbox templates: capture a prepared rootfs and boot from it.
//!
//! Building requires a paused sandbox, so the captured tree is the frozen
//! merged view. A template is a named rootfs cache entry, so a new sandbox
//! uses one by naming it as its suite.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn legacy(socket: &std::path::Path, action: &str, params: serde_json::Value) -> serde_json::Value {
    let mut stream = UnixStream::connect(socket).expect("connect");
    let mut payload =
        serde_json::to_vec(&json!({ "action": action, "params": params })).expect("encode");
    payload.push(b'\n');
    stream.write_all(&payload).expect("send");
    stream.flush().expect("flush");
    let mut line = String::new();
    BufReader::new(&stream)
        .read_line(&mut line)
        .expect("read response");
    serde_json::from_str(&line).expect("parse response")
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_paused_sandbox_captures_a_bootable_template() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-sandbox-template");
    let socket_dir = state_dir("enclave-int-sandbox-template-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(socket.clone());
    client
        .put(
            "/v1/sandboxes/src",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    let setup = legacy(
        &socket,
        "sandbox.exec_setup",
        json!({ "sandbox": "src", "command": "printf tpl > /tpl-marker" }),
    );
    assert_eq!(setup["ok"], true, "{setup}");

    let running = daemon.cli(&["sandbox-template", "build", "src", "--name", "tpl1"]);
    assert!(
        !running.status.success(),
        "a running sandbox must refuse capture"
    );
    client
        .post("/v1/sandboxes/src/pause", Some(&json!({})))
        .expect("pause sandbox");
    daemon.cli_ok(&["sandbox-template", "build", "src", "--name", "tpl1"]);
    let listed = daemon.cli(&["sandbox-template", "list"]);
    assert!(listed.status.success());
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(text.contains("tpl1"), "{text}");

    client
        .put(
            "/v1/sandboxes/child",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "tpl1"
            })),
        )
        .expect("ensure sandbox from template");
    client
        .put(
            "/v1/sandboxes/child/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");
    let result = client
        .post(
            "/v1/sandboxes/child/workspaces/app/exec",
            Some(&json!({ "argv": ["/bin/cat", "/tpl-marker"], "cwd": "/home" })),
        )
        .expect("read the marker");
    assert_eq!(result["exit_code"], 0, "{result}");
    let stdout = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        result["stdout_base64"].as_str().expect("stdout base64"),
    )
    .expect("decode stdout");
    assert_eq!(stdout, b"tpl");

    daemon.cli_ok(&["sandbox-template", "remove", "tpl1"]);
    let listed = daemon.cli(&["sandbox-template", "list"]);
    assert!(listed.status.success());
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(!text.contains("tpl1"), "{text}");

    client
        .post("/v1/sandboxes/src/resume", Some(&json!({})))
        .expect("resume sandbox");
    client.delete("/v1/sandboxes/src").expect("destroy src");
    client.delete("/v1/sandboxes/child").expect("destroy child");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
