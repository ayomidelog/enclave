//! Cooperative cancellation of a running lifecycle operation.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{enclave_binary, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn cancelling_a_running_operation_stops_its_work_and_closes_the_journal() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-operation-cancel");
    let socket_dir = state_dir("enclave-int-operation-cancel-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let pid_file = state.join("plugin-data/slow-start/slow-plugin.pid");
    install_slow_plugin(&state, &pid_file);

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/cancel",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/cancel/workspaces/app",
            Some(&json!({ "start": false })),
        )
        .expect("create workspace");

    let start_client = Client::new(&socket);
    let start = std::thread::spawn(move || {
        start_client.post("/v1/sandboxes/cancel/workspaces/app/start", None)
    });

    wait_for(&pid_file, Duration::from_secs(10), "plugin pid file");
    let operation_id = wait_for_operation(&client, Duration::from_secs(10));
    let output = Command::new(enclave_binary())
        .arg("--socket")
        .arg(&socket)
        .args(["operation", "cancel", &operation_id])
        .output()
        .expect("run operation cancel");
    assert!(
        output.status.success(),
        "cancel failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let error = start
        .join()
        .expect("start thread")
        .expect_err("cancelled start must fail");
    assert_eq!(error.code(), Some(ErrorCode::OperationCancelled), "{error}");

    let operation = client
        .get(&format!(
            "/v1/operations/{operation_id}/wait?timeout_ms=10000"
        ))
        .expect("wait operation");
    assert_eq!(operation["state"], "cancelled", "{operation}");
    assert_eq!(operation["error"]["code"], "OPERATION_CANCELLED");
    assert!(operation["finished_at"].is_string(), "{operation}");
    assert!(
        operation["phases"]
            .as_array()
            .is_some_and(|phases| phases.iter().any(|phase| phase["name"] == "cancelling")),
        "{operation}"
    );
    let journal = state
        .join("operations")
        .join(format!("{operation_id}.json"));
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(&journal).expect("journal")).expect("journal json");
    assert_eq!(record["status"], "cancelled", "{record}");

    let plugin_pid: u32 = fs::read_to_string(&pid_file)
        .expect("read plugin pid")
        .trim()
        .parse()
        .expect("plugin pid");
    wait_for_gone(plugin_pid, Duration::from_secs(5));
    let workspace = client
        .get("/v1/sandboxes/cancel/workspaces/app/status")
        .expect("workspace status");
    assert!(
        !matches!(workspace["status"].as_str(), Some("starting" | "running")),
        "{workspace}"
    );

    let logs = client
        .get(&format!("/v1/operations/{operation_id}/logs"))
        .expect("operation logs");
    let lines = logs["logs"].as_array().expect("log lines");
    assert!(
        lines
            .iter()
            .any(|line| line["phase"].is_string() && line["duration_ms"].is_u64()),
        "operation lines must carry phase and duration: {logs}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line["error_code"] == "OPERATION_CANCELLED"),
        "the cancelled operation must log its error code: {logs}"
    );

    client
        .post("/v1/sandboxes/cancel/workspaces/app/start", None)
        .expect("a cancelled start must leave a restartable workspace");
    let workspace = client
        .get("/v1/sandboxes/cancel/workspaces/app/status")
        .expect("workspace status");
    assert_eq!(workspace["status"], "running", "{workspace}");

    client
        .delete("/v1/sandboxes/cancel")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

fn install_slow_plugin(state: &std::path::Path, pid_file: &std::path::Path) {
    let directory = state.join("plugins/slow");
    fs::create_dir_all(&directory).expect("plugin directory");
    let script = directory.join("slow.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$$\" > '{}'\nsleep 30\nprintf '%s\\n' '{{\"result\":{{\"decision\":\"allow\"}}}}'\n",
            pid_file.display()
        ),
    )
    .expect("plugin script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        directory.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"slow-start\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"/bin/sh\"\nargs = [\"{}\", \"{}\"]\ntimeout_secs = 60\n",
            script.display(),
            pid_file.display()
        ),
    )
    .expect("plugin manifest");
}

fn wait_for(path: &std::path::Path, timeout: Duration, label: &str) {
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

fn wait_for_operation(client: &Client, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let operations = client
            .get("/v1/operations?kind=workspace.start&state=running&limit=20")
            .expect("list operations");
        if let Some(operation) = operations.as_array().and_then(|operations| {
            operations
                .iter()
                .find(|operation| operation["kind"] == "workspace.start")
        }) {
            return operation["operation_id"]
                .as_str()
                .expect("operation id")
                .to_string();
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for a running start operation"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_gone(pid: u32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(
            Instant::now() < deadline,
            "plugin process {pid} is still running"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}
