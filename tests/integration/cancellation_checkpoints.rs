//! Cancellation checkpoints for workspace definition and artifact operations.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_client::ClientError;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

struct BlockedOperation {
    id: String,
    handle: thread::JoinHandle<anyhow::Result<serde_json::Value>>,
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn blocked_definition_and_artifact_operations_cancel_without_side_effects() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-cancel-checkpoints");
    let socket_dir = state_dir("enclave-int-cancel-checkpoints-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);

    client
        .put(
            "/v1/sandboxes/ops",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm",
                "memory_mb": 512,
                "max_procs": 128
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/ops/workspaces/app",
            Some(&json!({
                "start": true,
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("ensure workspace");
    for index in 0..7 {
        client
            .put(
                &format!("/v1/sandboxes/ops/workspaces/blocker-{index}"),
                Some(&json!({ "start": false })),
            )
            .expect("create blocker workspace");
    }

    let gate = state.join("cancel-gate");
    let plugin_pid = state.join("plugin-data/cancel-hold/pid");
    install_hold_plugin(&state, &gate, &plugin_pid);

    let before = client
        .get("/v1/sandboxes/ops/workspaces/app/status")
        .expect("workspace status");
    let before_memory = before["limits"]["memory_bytes"].clone();
    let before_network = client
        .get("/v1/sandboxes/ops/workspaces/app/network")
        .expect("network policy");
    let before_sandbox = client.get("/v1/sandboxes/ops").expect("sandbox status");

    let app = "/v1/sandboxes/ops/workspaces/app";
    let cases = [
        (
            "snapshot",
            "POST",
            format!("{app}/snapshots"),
            json!({ "name": "cancelled-snapshot" }),
        ),
        (
            "clone",
            "POST",
            format!("{app}/clone"),
            json!({ "names": ["cancelled-clone"] }),
        ),
        (
            "template",
            "POST",
            "/v1/templates".to_string(),
            json!({ "sandbox": "ops", "workspace": "app", "name": "cancelled-template", "version": "1" }),
        ),
        (
            "update",
            "POST",
            format!("{app}/update"),
            json!({ "limits": { "memory_mb": 128 } }),
        ),
        (
            "resize",
            "POST",
            format!("{app}/resize"),
            json!({ "memory_mb": 512 }),
        ),
        (
            "network",
            "PUT",
            format!("{app}/network"),
            json!({ "network": { "default": "deny" } }),
        ),
        (
            "sandbox update",
            "POST",
            "/v1/sandboxes/ops/update".to_string(),
            json!({ "memory_mb": 1024 }),
        ),
    ];
    for (index, (label, method, path, body)) in cases.into_iter().enumerate() {
        run_wave(
            &client,
            &socket,
            &plugin_pid,
            &gate,
            &format!("blocker-{index}"),
            vec![(label, method, path, body)],
        );
    }

    let snapshots = client
        .get("/v1/sandboxes/ops/workspaces/app/snapshots")
        .expect("snapshots");
    assert!(
        !snapshots.to_string().contains("cancelled-snapshot"),
        "{snapshots}"
    );
    let workspaces = client
        .get("/v1/sandboxes/ops/workspaces")
        .expect("workspaces");
    assert!(
        !workspaces.to_string().contains("cancelled-clone"),
        "{workspaces}"
    );
    let templates = client.get("/v1/templates").expect("templates");
    assert!(
        !templates.to_string().contains("cancelled-template"),
        "{templates}"
    );
    let after = client
        .get("/v1/sandboxes/ops/workspaces/app/status")
        .expect("workspace status after cancellation");
    assert_eq!(after["limits"]["memory_bytes"], before_memory, "{after}");
    let network = client
        .get("/v1/sandboxes/ops/workspaces/app/network")
        .expect("network policy after cancellation");
    assert_eq!(network, before_network);
    let sandbox = client.get("/v1/sandboxes/ops").expect("sandbox status");
    assert_eq!(
        sandbox["limits"]["memory_bytes"],
        before_sandbox["limits"]["memory_bytes"]
    );

    client.delete("/v1/sandboxes/ops").expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

fn run_wave(
    client: &Client,
    socket: &Path,
    plugin_pid: &Path,
    gate: &Path,
    blocker: &str,
    operations: Vec<(&str, &str, String, serde_json::Value)>,
) {
    let _ = fs::remove_file(plugin_pid);
    fs::write(gate, "hold").expect("hold gate");
    let blocker = spawn_request(
        socket,
        enclave_protocol::http::Method::Post,
        "/v1/workspaces/start-many",
        json!({ "workspaces": [{ "sandbox": "ops", "sandbox_id": "ops", "name": blocker }] }),
    );
    wait_for_path(plugin_pid, Duration::from_secs(10), "blocker plugin");

    let operations = operations
        .into_iter()
        .map(|(label, method, path, body)| {
            let request_method = match method {
                "PUT" => enclave_protocol::http::Method::Put,
                _ => enclave_protocol::http::Method::Post,
            };
            (label, spawn_request(socket, request_method, &path, body))
        })
        .collect::<Vec<_>>();
    for (label, operation) in &operations {
        request_cancel(client, &operation.id, label);
    }
    fs::remove_file(gate).expect("release the blocker");
    blocker
        .handle
        .join()
        .expect("blocker thread")
        .expect("blocker start");
    for (label, operation) in operations {
        let error = operation
            .handle
            .join()
            .unwrap_or_else(|_| panic!("{label} thread panicked"))
            .expect_err("the blocked operation must return cancelled");
        assert_cancelled(error, label);
    }
}

fn spawn_request(
    socket: &Path,
    method: enclave_protocol::http::Method,
    path: &str,
    body: serde_json::Value,
) -> BlockedOperation {
    let id = uuid::Uuid::new_v4().to_string();
    let socket = PathBuf::from(socket);
    let path = path.to_string();
    let operation_id = id.clone();
    BlockedOperation {
        id,
        handle: thread::spawn(move || {
            let client = Client::new(socket);
            client
                .request_with_operation(method, &path, Some(&body), None, &operation_id)
                .map_err(anyhow::Error::new)
        }),
    }
}

fn request_cancel(client: &Client, id: &str, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match client.post(&format!("/v1/operations/{id}/cancel"), None) {
            Ok(_) => return,
            Err(error) if error.code() == Some(ErrorCode::OperationNotFound) => {
                assert!(
                    Instant::now() < deadline,
                    "{label} operation {id} never became active"
                );
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("{label} cancel request failed: {error}"),
        }
    }
}

fn install_hold_plugin(state: &Path, gate: &Path, pid_file: &Path) {
    let directory = state.join("plugins/cancel-hold");
    fs::create_dir_all(&directory).expect("plugin directory");
    let script = directory.join("hold.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$$\" > '{}'\nread line\nwhile [ -e '{}' ]; do sleep 0.05; done\nprintf '%s\\n' '{{\"result\":{{\"decision\":\"allow\"}}}}'\n",
            pid_file.display(),
            gate.display()
        ),
    )
    .expect("plugin script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        directory.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"cancel-hold\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"/bin/sh\"\nargs = [\"{}\"]\ntimeout_secs = 120\n",
            script.display()
        ),
    )
    .expect("plugin manifest");
}

fn wait_for_path(path: &Path, timeout: Duration, label: &str) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {label} at {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn assert_cancelled(error: anyhow::Error, label: &str) {
    let code = error
        .downcast_ref::<ClientError>()
        .and_then(ClientError::code);
    assert_eq!(
        code,
        Some(ErrorCode::OperationCancelled),
        "{label} returned {error:#}"
    );
}
