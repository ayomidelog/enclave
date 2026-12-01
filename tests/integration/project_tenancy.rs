//! Project roles, quotas, and state isolation inside one shared daemon.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::{json, Value};

use super::support::{enclave_binary, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

const VIEWER_UID: u32 = 61_234;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn projects_enforce_roles_quotas_and_isolate_state() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-project-tenancy");
    let socket_dir = state_dir("enclave-int-project-tenancy-socket");
    prepare_cached_rootfs(&state, "bookworm");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    grant_socket_group(&socket);
    let viewer_binary = install_viewer_binary(&socket_dir);

    let admin = Client::new(&socket).with_project("default");
    let info = admin.get("/v1/daemon").expect("daemon info");
    assert_eq!(info["capabilities"]["projects"], true, "{info}");
    daemon.cli_ok(&[
        "project",
        "shared",
        "create",
        "alpha",
        "--max-workspaces",
        "1",
        "--max-requests-per-minute",
        "500",
        "--max-memory-mb",
        "100",
        "--max-disk-mb",
        "64",
        "--max-cpu-percent",
        "60",
        "--max-processes",
        "40",
        "--max-snapshots",
        "1",
        "--max-templates",
        "1",
    ]);
    admin
        .put(
            &format!("/v1/projects/alpha/members/{VIEWER_UID}"),
            Some(&json!({ "role": "viewer" })),
        )
        .expect("add viewer");

    let alpha = Client::new(&socket).with_project("alpha");
    alpha
        .put(
            "/v1/sandboxes/alpha-box",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure alpha sandbox");
    alpha
        .put(
            "/v1/sandboxes/alpha-box/workspaces/one",
            Some(&json!({
                "start": true,
                "memory_mb": 64,
                "disk_mb": 32,
                "cpu_percent": 50,
                "max_procs": 32
            })),
        )
        .expect("ensure first alpha workspace");

    let quota = alpha
        .put(
            "/v1/sandboxes/alpha-box/workspaces/two",
            Some(&json!({ "start": false })),
        )
        .expect_err("workspace quota must reject a second workspace");
    assert_eq!(
        quota.code(),
        Some(ErrorCode::WorkspaceAtCapacity),
        "{quota}"
    );

    admin
        .put(
            "/v1/sandboxes/default-box",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure default sandbox");

    let usage = daemon.cli(&["project", "shared", "usage", "alpha"]);
    assert!(
        usage.status.success(),
        "project usage failed: {}{}",
        String::from_utf8_lossy(&usage.stdout),
        String::from_utf8_lossy(&usage.stderr)
    );
    let usage: Value = serde_json::from_slice(&usage.stdout).expect("usage JSON");
    assert_eq!(usage["running_memory_bytes"], 64 * 1024 * 1024, "{usage}");
    assert_eq!(usage["allocated_disk_bytes"], 32 * 1024 * 1024, "{usage}");
    assert_eq!(usage["running_cpu_percent"], 50.0, "{usage}");
    assert_eq!(usage["running_process_limit"], 32, "{usage}");
    assert_eq!(usage["total_snapshots"], 0, "{usage}");
    assert_eq!(usage["total_templates"], 0, "{usage}");

    alpha
        .post(
            "/v1/sandboxes/alpha-box/workspaces/one/snapshots",
            Some(&json!({ "name": "snap-one" })),
        )
        .expect("create first snapshot");
    let snapshots = alpha
        .post(
            "/v1/sandboxes/alpha-box/workspaces/one/snapshots",
            Some(&json!({ "name": "snap-two" })),
        )
        .expect_err("snapshot quota must reject a second snapshot");
    assert_eq!(
        snapshots.code(),
        Some(ErrorCode::WorkspaceAtCapacity),
        "{snapshots}"
    );

    alpha
        .post(
            "/v1/templates",
            Some(&json!({
                "sandbox": "alpha-box",
                "workspace": "one",
                "name": "alpha-template",
                "version": "1"
            })),
        )
        .expect("build first template");
    let templates = alpha
        .post(
            "/v1/templates",
            Some(&json!({
                "sandbox": "alpha-box",
                "workspace": "one",
                "name": "second-template",
                "version": "1"
            })),
        )
        .expect_err("template quota must reject a second template");
    assert_eq!(
        templates.code(),
        Some(ErrorCode::WorkspaceAtCapacity),
        "{templates}"
    );
    assert!(state
        .join("projects")
        .join("alpha")
        .join("templates")
        .join("alpha-template")
        .join("1")
        .is_dir());
    let alpha_templates = alpha.get("/v1/templates").expect("alpha templates");
    assert_eq!(
        alpha_templates.as_array().map(Vec::len),
        Some(1),
        "{alpha_templates}"
    );
    assert_eq!(alpha_templates[0]["project"], "alpha", "{alpha_templates}");
    let default_templates = admin.get("/v1/templates").expect("default templates");
    assert_eq!(
        default_templates.as_array().map(Vec::len),
        Some(0),
        "{default_templates}"
    );

    let usage = daemon.cli(&["project", "shared", "usage", "alpha"]);
    assert!(
        usage.status.success(),
        "project usage after snapshots failed: {}{}",
        String::from_utf8_lossy(&usage.stdout),
        String::from_utf8_lossy(&usage.stderr)
    );
    let usage: Value = serde_json::from_slice(&usage.stdout).expect("usage JSON");
    assert_eq!(usage["total_snapshots"], 1, "{usage}");
    assert_eq!(usage["total_templates"], 1, "{usage}");

    let alpha_boxes = alpha.get("/v1/sandboxes").expect("alpha sandboxes");
    assert!(
        alpha_boxes.to_string().contains("alpha-box"),
        "{alpha_boxes}"
    );
    assert!(
        !alpha_boxes.to_string().contains("default-box"),
        "{alpha_boxes}"
    );
    let default_boxes = admin.get("/v1/sandboxes").expect("default sandboxes");
    assert!(
        default_boxes.to_string().contains("default-box"),
        "{default_boxes}"
    );
    assert!(
        !default_boxes.to_string().contains("alpha-box"),
        "{default_boxes}"
    );

    let alpha_id = sandbox_id(&alpha_boxes, "alpha-box");
    let default_id = sandbox_id(&default_boxes, "default-box");
    assert!(state
        .join("projects")
        .join("alpha")
        .join("sandboxes")
        .join(&alpha_id)
        .is_dir());
    assert!(state.join("sandboxes").join(&default_id).is_dir());

    let cross = alpha
        .get("/v1/sandboxes/default-box")
        .expect_err("cross-project sandbox access must fail");
    assert_eq!(cross.code(), Some(ErrorCode::ProjectForbidden), "{cross}");
    let reverse = admin
        .get("/v1/sandboxes/alpha-box")
        .expect_err("the default project must not see alpha");
    assert_eq!(
        reverse.code(),
        Some(ErrorCode::ProjectForbidden),
        "{reverse}"
    );

    let alpha_audit = alpha.get("/v1/audit").expect("alpha audit");
    let alpha_entries = alpha_audit.as_array().cloned().unwrap_or_default();
    assert!(!alpha_entries.is_empty(), "alpha audit was empty");
    assert!(
        alpha_entries.iter().any(|entry| {
            entry["result"] == "denied" && entry["error_code"] == "PROJECT_FORBIDDEN"
        }),
        "cross-project denial missing from the audit chain: {alpha_audit:?}"
    );
    assert!(
        alpha_entries
            .iter()
            .all(|entry| entry["project"] == "alpha"),
        "{alpha_audit:?}"
    );
    let default_audit = admin.get("/v1/audit").expect("default audit");
    let default_entries = default_audit.as_array().cloned().unwrap_or_default();
    assert!(
        default_entries
            .iter()
            .all(|entry| entry["project"] == "default"),
        "{default_audit:?}"
    );
    let alpha_verify = alpha
        .get("/v1/audit/verify")
        .expect("verify alpha audit chain");
    assert_eq!(alpha_verify["ok"], true, "{alpha_verify}");
    let default_verify = admin
        .get("/v1/audit/verify")
        .expect("verify default audit chain");
    assert_eq!(default_verify["ok"], true, "{default_verify}");

    assert!(state
        .join("projects")
        .join("alpha")
        .join("operations")
        .is_dir());
    assert!(state
        .join("projects")
        .join("alpha")
        .join("audit")
        .join("audit.log")
        .is_file());
    let alpha_ops = alpha.get("/v1/operations").expect("alpha operations");
    let alpha_ops = alpha_ops.as_array().cloned().unwrap_or_default();
    assert!(!alpha_ops.is_empty(), "alpha operations were not recorded");
    assert!(
        alpha_ops
            .iter()
            .all(|operation| operation["project"] == "alpha"),
        "{alpha_ops:?}"
    );
    let default_ops = admin.get("/v1/operations").expect("default operations");
    let default_ops = default_ops.as_array().cloned().unwrap_or_default();
    assert!(
        default_ops
            .iter()
            .all(|operation| operation["project"] == "default"),
        "{default_ops:?}"
    );

    let lease = alpha
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "alpha-box", "workspace": "one" },
                "holder": "alpha-holder",
                "ttl_ms": 60_000
            })),
        )
        .expect("acquire alpha lease");
    let lease_id = lease["lease_id"].as_str().expect("lease id").to_string();
    let alpha_leases = alpha.get("/v1/leases").expect("alpha leases");
    assert!(
        alpha_leases.to_string().contains(&lease_id),
        "{alpha_leases}"
    );
    let default_leases = admin.get("/v1/leases").expect("default leases");
    assert!(
        !default_leases.to_string().contains(&lease_id),
        "{default_leases}"
    );
    let cross_lease = alpha
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "default-box" },
                "holder": "cross-project"
            })),
        )
        .expect_err("a lease must not cross the project boundary");
    assert_eq!(
        cross_lease.code(),
        Some(ErrorCode::ProjectForbidden),
        "{cross_lease}"
    );

    let events = read_project_events(&socket, "alpha", &alpha, &admin);

    let beta = admin
        .post(
            "/v1/projects",
            Some(&json!({ "name": "beta", "max_requests_per_minute": 2 })),
        )
        .expect("create beta");
    let beta = Client::new(&socket).with_project(beta["name"].as_str().unwrap());
    beta.get("/v1/projects/beta").expect("first beta request");
    beta.get("/v1/projects/beta").expect("second beta request");
    let limited = beta
        .get("/v1/projects/beta")
        .expect_err("the third beta request must be rate limited");
    assert_eq!(limited.code(), Some(ErrorCode::RateLimited), "{limited}");

    let flag_selected = cli_as_with_project_flag(
        &viewer_binary,
        VIEWER_UID,
        &socket,
        "alpha",
        &["list", "--json"],
    );
    assert!(
        flag_selected.status.success(),
        "--project could not select the shared namespace: {}{}",
        String::from_utf8_lossy(&flag_selected.stdout),
        String::from_utf8_lossy(&flag_selected.stderr)
    );

    let listed = cli_as(
        &viewer_binary,
        VIEWER_UID,
        &socket,
        "alpha",
        &["list", "--json"],
    );
    assert!(
        listed.status.success(),
        "viewer could not list alpha: {}{}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr)
    );
    assert!(
        String::from_utf8_lossy(&listed.stdout).contains("alpha-box"),
        "{}",
        String::from_utf8_lossy(&listed.stdout)
    );

    let denied = cli_as(
        &viewer_binary,
        VIEWER_UID,
        &socket,
        "alpha",
        &["stop", "alpha-box", "--json"],
    );
    assert_eq!(
        failure_code(&denied).as_deref(),
        Some("PROJECT_FORBIDDEN"),
        "{}",
        String::from_utf8_lossy(&denied.stdout)
    );

    let default_denied = cli_as(&viewer_binary, VIEWER_UID, &socket, "", &["list", "--json"]);
    assert_eq!(
        failure_code(&default_denied).as_deref(),
        Some("PROJECT_FORBIDDEN"),
        "{}",
        String::from_utf8_lossy(&default_denied.stdout)
    );

    admin
        .put(
            &format!("/v1/projects/alpha/members/{VIEWER_UID}"),
            Some(&json!({ "role": "operator" })),
        )
        .expect("promote to operator");
    let operator_denied = cli_as(
        &viewer_binary,
        VIEWER_UID,
        &socket,
        "alpha",
        &[
            "project", "shared", "set-role", "alpha", "61235", "viewer", "--json",
        ],
    );
    assert_eq!(
        failure_code(&operator_denied).as_deref(),
        Some("PROJECT_FORBIDDEN"),
        "{}",
        String::from_utf8_lossy(&operator_denied.stdout)
    );

    admin
        .put(
            &format!("/v1/projects/alpha/members/{VIEWER_UID}"),
            Some(&json!({ "role": "admin" })),
        )
        .expect("promote to admin");
    let admin_ok = cli_as(
        &viewer_binary,
        VIEWER_UID,
        &socket,
        "alpha",
        &[
            "project", "shared", "set-role", "alpha", "61235", "viewer", "--json",
        ],
    );
    assert!(
        admin_ok.status.success(),
        "project admin could not set a role: {}{}",
        String::from_utf8_lossy(&admin_ok.stdout),
        String::from_utf8_lossy(&admin_ok.stderr)
    );

    alpha.delete("/v1/leases/{lease_id}").ok();
    alpha.delete("/v1/sandboxes/alpha-box").ok();
    admin.delete("/v1/sandboxes/default-box").ok();
    drop(daemon);
    let _ = std::fs::remove_dir_all(socket_dir);
    let _ = std::fs::remove_dir_all(state);
    assert!(events.contains("\"project\":\"alpha\""), "{events}");
    assert!(!events.contains("\"project\":\"default\""), "{events}");
}

fn read_project_events(socket: &Path, project: &str, alpha: &Client, admin: &Client) -> String {
    let mut stream = UnixStream::connect(socket).expect("connect event stream");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("event read timeout");
    write!(
        stream,
        "GET /v1/events?since=0 HTTP/1.1\r\nEnclave-Protocol: 1\r\nEnclave-Project: {project}\r\nConnection: close\r\n\r\n"
    )
    .expect("write event request");
    stream.flush().expect("flush event request");

    alpha
        .post("/v1/sandboxes/alpha-box/start", Some(&json!({})))
        .ok();
    admin
        .post("/v1/sandboxes/default-box/start", Some(&json!({})))
        .ok();

    let mut collected = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => collected.extend_from_slice(&buffer[..read]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(error) => panic!("event stream read failed: {error}"),
        }
    }
    String::from_utf8_lossy(&collected).to_string()
}

fn grant_socket_group(socket: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let path = CString::new(socket.as_os_str().as_bytes()).expect("socket path");
    let result = unsafe { libc::chown(path.as_ptr(), 0, VIEWER_UID) };
    assert_eq!(result, 0, "chgrp the test socket");
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .expect("make the test socket reachable by the viewer uid");
}

fn install_viewer_binary(directory: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = directory.join("enclave-viewer");
    std::fs::copy(enclave_binary(), &path).expect("copy the CLI for the viewer uid");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("make the copied CLI executable");
    path
}

fn cli_as_with_project_flag(
    binary: &Path,
    uid: u32,
    socket: &Path,
    project: &str,
    args: &[&str],
) -> Output {
    Command::new(binary)
        .uid(uid)
        .gid(uid)
        .env("HOME", "/tmp")
        .env_remove("ENCLAVE_PROJECT")
        .arg("--socket")
        .arg(socket)
        .arg("--project")
        .arg(project)
        .args(args)
        .output()
        .expect("run the enclave CLI with --project")
}

fn cli_as(binary: &Path, uid: u32, socket: &Path, project: &str, args: &[&str]) -> Output {
    let mut command = Command::new(binary);
    command
        .uid(uid)
        .gid(uid)
        .env("HOME", "/tmp")
        .env("ENCLAVE_PROJECT", project)
        .arg("--socket")
        .arg(socket)
        .args(args);
    command
        .output()
        .expect("run the enclave CLI as a project member")
}

fn failure_code(output: &Output) -> Option<String> {
    let text = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(text.trim()).ok()?;
    value
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn sandbox_id(list: &Value, name: &str) -> String {
    list.as_array()
        .and_then(|items| items.iter().find(|item| item["name"] == name))
        .and_then(|item| item["id"].as_str())
        .unwrap_or_else(|| panic!("sandbox {name} not found in {list}"))
        .to_string()
}
