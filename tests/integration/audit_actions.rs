//! Audit coverage for every mutating action, secret exclusion, and overload.
//!
//! The per-action test drives one representative of each audited operation
//! against a live daemon and asserts the chain records it under the right
//! action name, including a policy denial and the absence of read
//! operations. The canary test proves secret values never reach the audit
//! files. The flood test overflows the exec queue and proves the chain
//! stays valid and complete under contention.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::sync::Barrier;
use std::time::{Duration, Instant};

use enclave::auth::{AuthManager, TokenScope};
use enclave_client::Client;
use serde_json::json;

use super::support::{enclave_binary, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn audit_entries(client: &Client, filter: &str) -> Vec<serde_json::Value> {
    client
        .get(&format!("/v1/audit{filter}"))
        .expect("read audit")
        .as_array()
        .expect("audit list")
        .clone()
}

fn assert_audited(client: &Client, action: &str, result: &str) {
    let entries = audit_entries(client, &format!("?action={action}"));
    let entry = entries
        .iter()
        .find(|entry| entry["result"] == result)
        .unwrap_or_else(|| panic!("expected a {result} audit entry for {action}: {entries:?}"));
    assert_eq!(entry["action"], action);
    assert!(entry["actor_uid"].is_number(), "{entry}");
    assert!(entry.get("connection").is_some(), "{entry}");
    assert!(entry["operation_id"].is_string(), "{entry}");
}

const VIEWER_UID: u32 = 61_234;

fn grant_socket_group(socket: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(socket.as_os_str().as_bytes()).expect("socket path");
    let result = unsafe { libc::chown(path.as_ptr(), 0, VIEWER_UID) };
    assert_eq!(result, 0, "chgrp the test socket");
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
        .expect("make the test socket reachable by the viewer uid");
}

fn wait_for_daemon_exit(daemon: &TestDaemon, socket: &Path) {
    let pid = daemon.pid();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let proc_gone = !Path::new(&format!("/proc/{pid}")).exists();
        let socket_dead = UnixStream::connect(socket).is_err();
        if proc_gone && socket_dead {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "daemon pid {pid} did not exit after stop"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn every_mutating_action_is_audited_and_reads_are_not() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-audit-actions");
    let socket_dir = state_dir("enclave-int-audit-actions-socket");
    prepare_cached_rootfs(&state, "bookworm");

    let plugin_dir = state.join("plugins/test-policy");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("deny.sh");
    fs::write(
        &script,
        "#!/bin/sh\nread line\ncase \"$line\" in\n  *'\"name\":\"blocked\"'*) printf '%s\\n' '{\"result\":{\"decision\":\"deny\",\"message\":\"blocked\"}}' ;;\n  *) printf '%s\\n' '{\"result\":{\"decision\":\"allow\"}}' ;;\nesac\n",
    )
    .expect("plugin script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"test-policy\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"{}\"\ntimeout_secs = 5\n",
            script.display()
        ),
    )
    .expect("plugin manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(socket.clone());
    daemon.cli_ok(&["project", "shared", "create", "alpha"]);
    grant_socket_group(&socket);
    let viewer_binary = socket_dir.join("enclave-viewer");
    std::fs::copy(enclave_binary(), &viewer_binary).expect("copy the CLI for the viewer uid");
    std::fs::set_permissions(&viewer_binary, std::fs::Permissions::from_mode(0o755))
        .expect("make the copied CLI executable");
    client
        .put(
            "/v1/sandboxes/audit-sb",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/audit-sb/workspaces/blocked",
            Some(&json!({})),
        )
        .expect_err("policy plugin must deny the blocked workspace");
    client
        .put("/v1/sandboxes/audit-sb/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    client
        .post(
            "/v1/sandboxes/audit-sb/workspaces/app/start",
            Some(&json!({})),
        )
        .expect("start workspace");
    client
        .post(
            "/v1/sandboxes/audit-sb/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/true"],
                "cwd": "/home"
            })),
        )
        .expect("exec");
    client
        .put(
            "/v1/sandboxes/audit-sb/workspaces/app/network",
            Some(&json!({ "network": { "default": "allow" } })),
        )
        .expect("set network policy");
    client
        .post(
            "/v1/sandboxes/audit-sb/workspaces/app/snapshots",
            Some(&json!({})),
        )
        .expect("create snapshot");
    let lease = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "audit-sb", "workspace": "app" },
                "holder": "audit-test",
                "ttl_ms": 60_000,
                "on_release": { "workspaces": "keep" }
            })),
        )
        .expect("acquire lease");
    let lease_id = lease["lease_id"].as_str().expect("lease id").to_string();
    client
        .get(&format!("/v1/leases/{lease_id}"))
        .expect("get lease");
    client
        .post(&format!("/v1/leases/{lease_id}/renew"), Some(&json!({})))
        .expect("renew lease");
    client
        .delete(&format!("/v1/leases/{lease_id}"))
        .expect("release lease");
    client
        .post("/v1/daemon/log-level", Some(&json!({ "filter": "info" })))
        .expect("set log level");
    client
        .post(
            "/v1/sandboxes/audit-sb/workspaces/app/stop",
            Some(&json!({})),
        )
        .expect("stop workspace");
    let denied_stop = std::process::Command::new(&viewer_binary)
        .uid(VIEWER_UID)
        .gid(VIEWER_UID)
        .env("HOME", "/tmp")
        .env_remove("ENCLAVE_PROJECT")
        .arg("--socket")
        .arg(&socket)
        .arg("--project")
        .arg("default")
        .args(["workspace", "stop", "audit-sb", "app"])
        .output()
        .expect("run the viewer stop");
    assert!(
        !denied_stop.status.success(),
        "a uid outside the project must be denied"
    );
    client
        .delete("/v1/sandboxes/audit-sb")
        .expect("destroy sandbox");
    client
        .post("/v1/daemon/stop", Some(&json!({})))
        .expect("stop daemon");
    wait_for_daemon_exit(&daemon, &socket_dir.join("manager.sock"));

    daemon.start();
    client
        .post("/v1/daemon/drain", Some(&json!({ "timeout_ms": 1000 })))
        .expect("drain");
    for action in [
        "sandbox.ensure",
        "workspace.ensure",
        "workspace.start",
        "workspace.exec",
        "workspace.network.set",
        "workspace.snapshot",
        "lease.acquire",
        "lease.renew",
        "lease.release",
        "daemon.drain",
        "daemon.log_level",
        "workspace.stop",
        "sandbox.delete",
        // The shutdown entry keeps the legacy `shutdown` spelling; see the
        // audit-spellings break in the 3.0 migration guide.
        "shutdown",
    ] {
        assert_audited(&client, action, "succeeded");
    }
    let ensures = audit_entries(&client, "?action=workspace.ensure");
    assert!(
        ensures
            .iter()
            .any(|entry| entry["result"] == "failed" && entry["error_code"] == "POLICY_DENIED"),
        "expected a policy-denied workspace.ensure entry, found {ensures:?}"
    );
    // The viewer CLI pings (GET /v1/daemon) before its stop, and the project
    // scope rejects the non-member; the denial audits under the route's
    // daemon.info action with the uppercase code.
    let pings = audit_entries(&client, "?action=daemon.info");
    assert!(
        pings.iter().any(|entry| entry["result"] == "denied"
            && entry["error_code"] == "PROJECT_FORBIDDEN"
            && entry["actor_uid"] == VIEWER_UID),
        "expected a project-denied daemon info entry, found {pings:?}"
    );
    let reads = audit_entries(&client, "?action=lease.get");
    assert!(
        reads.is_empty(),
        "reads must not be audited as mutations: {reads:?}"
    );
    let report = client.get("/v1/audit/verify").expect("verify audit");
    assert_eq!(report["ok"], true, "{report}");

    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn audit_records_carry_no_secret_values() {
    if !root_only() {
        return;
    }
    const CANARY: &str = "audit-canary-9f2c7e1a";
    let state = state_dir("enclave-int-audit-secrets");
    let socket_dir = state_dir("enclave-int-audit-secrets-socket");
    prepare_cached_rootfs(&state, "bookworm");
    AuthManager::new(state.clone())
        .store_token(
            &TokenScope::User("alice".to_string()),
            "audit-canary-slot",
            CANARY,
            false,
        )
        .expect("store the canary slot");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/audit-secret",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/audit-secret/workspaces/app",
            Some(&json!({})),
        )
        .expect("ensure workspace");
    client
        .post(
            "/v1/sandboxes/audit-secret/workspaces/app/start",
            Some(&json!({})),
        )
        .expect("start workspace");
    client
        .post(
            "/v1/sandboxes/audit-secret/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", format!("echo {CANARY}")],
                "cwd": "/home"
            })),
        )
        .expect("exec that prints the canary");
    client
        .post(
            "/v1/sandboxes/audit-secret/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", format!("echo {CANARY}; exit 3")],
                "cwd": "/home"
            })),
        )
        .expect("failing exec still answers");

    let execs = audit_entries(&client, "?action=workspace.exec");
    assert_eq!(execs.len(), 2, "the canary execs must be audited");

    let mut audit_text = String::new();
    for entry in fs::read_dir(&state).expect("read state dir").flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name == "audit.log" || (name.starts_with("audit-") && name.ends_with(".log")) {
            audit_text.push_str(&fs::read_to_string(entry.path()).expect("read audit file"));
        }
    }
    assert!(
        !audit_text.is_empty(),
        "the scan is vacuous without audit content"
    );
    assert!(
        !audit_text.contains(CANARY),
        "the audit chain must never contain a secret value"
    );
    let auth_log = fs::read_to_string(state.join("auth/audit.log")).expect("read auth audit log");
    assert!(
        !auth_log.contains(CANARY),
        "the auth audit log must never contain a secret value: {auth_log}"
    );

    client
        .post(
            "/v1/sandboxes/audit-secret/workspaces/app/stop",
            Some(&json!({})),
        )
        .expect("stop workspace");
    client
        .delete("/v1/sandboxes/audit-secret")
        .expect("destroy sandbox");

    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_flood_is_shed_with_rate_limits_and_keeps_a_valid_chain() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-audit-flood");
    let socket_dir = state_dir("enclave-int-audit-flood-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(socket.clone());
    client
        .put(
            "/v1/sandboxes/audit-flood",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/audit-flood/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    client
        .post(
            "/v1/sandboxes/audit-flood/workspaces/app/start",
            Some(&json!({})),
        )
        .expect("start workspace");

    // Sustained loops of cheap reads, not one slow burst: execs pace a
    // closed loop below the budget on small hosts, while reads hold the
    // arrival rate far above the 120-request budget until it trips. The
    // limiter counts every route, so reads shed exactly like writes.
    const FLOOD_THREADS: usize = 64;
    const FLOOD_EACH: usize = 25;
    const FLOOD: usize = FLOOD_THREADS * FLOOD_EACH;
    let barrier = Barrier::new(FLOOD_THREADS);
    let outcomes = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(FLOOD_THREADS);
        for _ in 0..FLOOD_THREADS {
            handles.push(scope.spawn(|| {
                barrier.wait();
                let client = Client::new(socket.clone());
                (0..FLOOD_EACH)
                    .map(|_| match client.get("/v1/sandboxes") {
                        Ok(value) => json!({ "ok": true, "data": value }),
                        Err(error) => json!({
                            "ok": false,
                            "code": error.code().map(|code| code.to_string()),
                        }),
                    })
                    .collect::<Vec<_>>()
            }));
        }
        handles
            .into_iter()
            .flat_map(|handle| handle.join().expect("flood thread"))
            .collect::<Vec<_>>()
    });

    let rejected = outcomes
        .iter()
        .filter(|response| response["code"] == "RATE_LIMITED")
        .count();
    assert!(
        rejected >= 1,
        "a sustained flood over the 120-request budget must shed at least one request"
    );
    let completed = outcomes
        .iter()
        .filter(|response| response["ok"] == true)
        .count();
    assert_eq!(
        completed + rejected,
        FLOOD,
        "every flood request must either run or be shed with an explicit error"
    );

    // The flood exhausted this uid's budget; wait for a fresh window
    // before the verify and teardown calls.
    wait_for_budget(&client);
    let report = client.get("/v1/audit/verify").expect("verify audit");
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(
        report["entries"], 3,
        "reads and shed requests must not append entries: {report}"
    );

    client
        .post(
            "/v1/sandboxes/audit-flood/workspaces/app/stop",
            Some(&json!({})),
        )
        .expect("stop workspace");
    client
        .delete("/v1/sandboxes/audit-flood")
        .expect("destroy sandbox");

    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn wait_for_budget(client: &Client) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        match client.get("/v1/sandboxes") {
            Ok(_) => return,
            Err(error) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "rate budget never cleared: {error:?}"
                );
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
}
