//! Cross-project authorization matrix over the CLI surface.
//!
//! A user outside a project must get `PROJECT_FORBIDDEN` for everything in
//! it; a member of another project must not resolve its names at all, and
//! must be forbidden when reaching its objects by id.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};

use enclave_client::Client;
use serde_json::{json, Value};

use super::support::{enclave_binary, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

const BETA_UID: u32 = 61_235;

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn project_authz_matrix_denies_cross_project_access() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-project-authz");
    let socket_dir = state_dir("enclave-int-project-authz-socket");
    prepare_cached_rootfs(&state, "bookworm");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    grant_socket_group(&socket);
    let viewer = install_member_binary(&socket_dir);

    daemon.cli_ok(&["project", "shared", "create", "alpha"]);
    daemon.cli_ok(&["project", "shared", "create", "beta"]);
    let admin = Client::new(&socket).with_project("default");
    admin
        .put(
            &format!("/v1/projects/beta/members/{BETA_UID}"),
            Some(&json!({ "role": "operator" })),
        )
        .expect("add beta operator");

    let alpha = Client::new(&socket).with_project("alpha");
    alpha
        .put(
            "/v1/sandboxes/alpha-box",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm",
            })),
        )
        .expect("ensure alpha sandbox");
    alpha
        .put(
            "/v1/sandboxes/alpha-box/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure alpha workspace");
    alpha
        .post(
            "/v1/sandboxes/alpha-box/workspaces/app/snapshots",
            Some(&json!({ "name": "base" })),
        )
        .expect("snapshot alpha workspace");
    let beta = Client::new(&socket).with_project("beta");
    beta.put(
        "/v1/sandboxes/beta-box",
        Some(&json!({
            "bootstrap_method": "cached_rootfs",
            "suite": "bookworm",
        })),
    )
    .expect("ensure beta sandbox");
    beta.put(
        "/v1/sandboxes/beta-box/workspaces/app",
        Some(&json!({ "start": true })),
    )
    .expect("ensure beta workspace");

    let alpha_sandbox_id = sandbox_id(
        &alpha.get("/v1/sandboxes").expect("list alpha sandboxes"),
        "alpha-box",
    );

    // A caller outside alpha is forbidden everything in it, reads and writes.
    let forbidden = [
        vec!["list", "--json"],
        vec!["status", "alpha-box", "--json"],
        vec!["stats", "--json"],
        vec!["ps", "--json"],
        vec!["workspace", "list", "--json"],
        vec!["workspace", "status", "alpha-box", "app", "--json"],
        vec!["workspace", "stats", "alpha-box", "app", "--json"],
        vec![
            "workspace",
            "exec",
            "--json",
            "alpha-box",
            "app",
            "/bin/sh",
            "-c",
            "exit 0",
        ],
        vec![
            "workspace",
            "cp",
            "--json",
            "alpha-box",
            "app",
            "ws:/home/a",
            "/tmp/authz-probe",
        ],
        vec!["workspace", "snapshot-list", "alpha-box", "app", "--json"],
        vec!["workspace", "port", "list", "alpha-box", "app", "--json"],
        vec!["workspace", "network", "get", "alpha-box", "app", "--json"],
        vec!["template", "list", "--json"],
        vec!["lease", "list", "--json"],
        vec!["audit", "list", "--json"],
        vec!["operation", "list", "--json"],
        vec!["workspace", "stop", "alpha-box", "app", "--json"],
        vec!["stop", "alpha-box", "--json"],
    ];
    for args in &forbidden {
        let output = cli_as(&viewer, BETA_UID, &socket, "alpha", args);
        assert_eq!(
            failure_code(&output),
            Some("PROJECT_FORBIDDEN".to_string()),
            "outsider calling {args:?} must be forbidden: {}",
            String::from_utf8_lossy(&output.stderr),
        );
    }

    // The same name in two projects refers to two different objects.
    for (client, sandbox) in [(&alpha, "dupe"), (&beta, "dupe")] {
        client
            .put(
                &format!("/v1/sandboxes/{sandbox}"),
                Some(&json!({
                    "bootstrap_method": "cached_rootfs",
                    "suite": "bookworm",
                })),
            )
            .expect("ensure dupe sandbox");
    }
    let beta_dupe = cli_as(
        &viewer,
        BETA_UID,
        &socket,
        "beta",
        &["status", "dupe", "--json"],
    );
    assert!(
        beta_dupe.status.success(),
        "beta member reading beta dupe failed: {}",
        String::from_utf8_lossy(&beta_dupe.stderr),
    );
    let beta_id: Value =
        serde_json::from_str(&String::from_utf8_lossy(&beta_dupe.stdout)).expect("beta status");
    let alpha_dupe = alpha.get("/v1/sandboxes/dupe").expect("alpha dupe");
    assert_ne!(
        beta_id["id"], alpha_dupe["id"],
        "the shared name must resolve per project"
    );

    // A lone cross-project match resolves so the boundary can name the denial
    // rather than pretending the object does not exist.
    let output = cli_as(
        &viewer,
        BETA_UID,
        &socket,
        "beta",
        &["status", "alpha-box", "--json"],
    );
    assert_eq!(
        failure_code(&output),
        Some("PROJECT_FORBIDDEN".to_string()),
        "cross-project name access must be forbidden: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    // Reaching across by id is forbidden, not unknown.
    let output = cli_as(
        &viewer,
        BETA_UID,
        &socket,
        "beta",
        &["status", &alpha_sandbox_id, "--json"],
    );
    assert_eq!(
        failure_code(&output),
        Some("PROJECT_FORBIDDEN".to_string()),
        "cross-project id access must be forbidden: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    // The same caller works fine inside its own project.
    let output = cli_as(
        &viewer,
        BETA_UID,
        &socket,
        "beta",
        &["status", "beta-box", "--json"],
    );
    assert!(
        output.status.success(),
        "beta member reading beta-box failed: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    let output = cli_as(
        &viewer,
        BETA_UID,
        &socket,
        "beta",
        &[
            "workspace",
            "exec",
            "--json",
            "beta-box",
            "app",
            "/bin/sh",
            "-c",
            "exit 0",
        ],
    );
    assert!(
        output.status.success(),
        "beta member exec failed: {}",
        String::from_utf8_lossy(&output.stderr),
    );

    alpha.delete("/v1/sandboxes/alpha-box").ok();
    alpha.delete("/v1/sandboxes/dupe").ok();
    beta.delete("/v1/sandboxes/beta-box").ok();
    beta.delete("/v1/sandboxes/dupe").ok();
    drop(daemon);
    let _ = std::fs::remove_dir_all(&socket_dir);
    let _ = std::fs::remove_dir_all(&state);
}

fn grant_socket_group(socket: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(socket.as_os_str().as_bytes()).expect("socket path");
    let result = unsafe { libc::chown(path.as_ptr(), 0, BETA_UID) };
    assert_eq!(result, 0, "chgrp the test socket");
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .expect("make the test socket reachable by the member uid");
}

fn install_member_binary(directory: &Path) -> std::path::PathBuf {
    let path = directory.join("enclave-member");
    std::fs::copy(enclave_binary(), &path).expect("copy the CLI for the member uid");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("make the copied CLI executable");
    path
}

fn cli_as(binary: &Path, uid: u32, socket: &Path, project: &str, args: &[&str]) -> Output {
    Command::new(binary)
        .uid(uid)
        .gid(uid)
        .env("HOME", "/tmp")
        .env("ENCLAVE_PROJECT", project)
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .expect("run the enclave CLI as a project member")
}

fn failure_code(output: &Output) -> Option<String> {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str::<Value>(text.trim())
        .ok()?
        .get("error")?
        .get("code")?
        .as_str()
        .map(str::to_string)
}

fn sandbox_id(list: &Value, name: &str) -> String {
    list.as_array()
        .and_then(|items| items.iter().find(|item| item["name"] == name))
        .and_then(|item| item["id"].as_str())
        .unwrap_or_else(|| panic!("sandbox {name} not found in {list}"))
        .to_string()
}
