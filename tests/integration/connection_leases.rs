//! Connection-bound leases and on-release expiry.

use std::time::{Duration, Instant};

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_dropped_client_releases_its_lease_and_expiry_applies_on_release() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-connection-leases");
    let socket_dir = state_dir("enclave-int-connection-leases-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&["--sweep-interval-secs", "1"]);
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/lease",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    for workspace in ["dropme", "expire"] {
        client
            .put(
                &format!("/v1/sandboxes/lease/workspaces/{workspace}"),
                Some(&json!({})),
            )
            .expect("ensure workspace");
    }

    let bound = client
        .acquire_bound_lease(
            &json!({ "sandbox": "lease", "workspace": "dropme" }),
            "drop-client",
            60_000,
            &json!({ "workspaces": "keep" }),
        )
        .expect("acquire bound lease");
    let lease_id = bound.lease_id().to_string();
    let busy = client
        .post(
            "/v1/sandboxes/lease/workspaces/dropme/stop",
            Some(&json!({})),
        )
        .expect_err("the bound lease must block the stop");
    assert_eq!(busy.code(), Some(ErrorCode::SandboxBusy), "{busy}");

    drop(bound);
    wait_until(Duration::from_secs(5), || {
        let leases = client.get("/v1/leases").expect("list leases");
        !leases
            .as_array()
            .expect("lease list")
            .iter()
            .any(|lease| lease["lease_id"] == lease_id)
    });
    client
        .post(
            "/v1/sandboxes/lease/workspaces/dropme/stop",
            Some(&json!({})),
        )
        .expect("a released lease must permit teardown");

    let expired = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "lease", "workspace": "expire" },
                "holder": "expiry-client",
                "ttl_ms": 200,
                "on_release": { "workspaces": "stop" }
            })),
        )
        .expect("acquire expiring lease");
    let expired_id = expired["lease_id"].as_str().expect("lease id").to_string();
    wait_until(Duration::from_secs(6), || {
        client
            .get("/v1/sandboxes/lease/workspaces/expire/status")
            .map(|status| status["status"] == "stopped")
            .unwrap_or(false)
    });
    let leases = client.get("/v1/leases").expect("list leases");
    assert!(
        !leases
            .as_array()
            .expect("lease list")
            .iter()
            .any(|lease| lease["lease_id"] == expired_id),
        "{leases}"
    );

    client
        .delete("/v1/sandboxes/lease")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        assert!(Instant::now() < deadline, "condition was not met in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_restarted_daemon_hands_a_bound_lease_to_the_holder_who_returns() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-lease-handoff");
    let socket_dir = state_dir("enclave-int-lease-handoff-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&["--sweep-interval-secs", "1"]);
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/handoff",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/handoff/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");

    let bound = client
        .acquire_bound_lease(
            &json!({ "sandbox": "handoff", "workspace": "app" }),
            "returning-holder",
            60_000,
            &json!({ "workspaces": "stop" }),
        )
        .expect("acquire bound lease");
    assert!(!bound.lease_id().is_empty());

    let pid = daemon.pid();
    daemon.cli_ok(&["daemon", "stop"]);
    wait_for_exit(pid);
    drop(bound);
    daemon.start_with_args(&["--sweep-interval-secs", "1"]);

    let client = Client::new(&socket);
    let busy = client
        .post(
            "/v1/sandboxes/handoff/workspaces/app/stop",
            Some(&json!({})),
        )
        .expect_err("the handoff must still block the stop");
    assert_eq!(busy.code(), Some(ErrorCode::SandboxBusy), "{busy}");

    let adopted = client
        .acquire_bound_lease(
            &json!({ "sandbox": "handoff", "workspace": "app" }),
            "returning-holder",
            60_000,
            &json!({ "workspaces": "stop" }),
        )
        .expect("re-acquire after restart");
    let status = client
        .get("/v1/sandboxes/handoff/workspaces/app/status")
        .expect("workspace status");
    assert_eq!(
        status["status"], "running",
        "adopting the handoff must not run on_release: {status}"
    );
    let leases = client.get("/v1/leases").expect("list leases");
    assert_eq!(leases.as_array().map(Vec::len), Some(1), "{leases}");

    adopted.release().expect("release the adopted lease");
    wait_until(Duration::from_secs(10), || {
        client
            .get("/v1/sandboxes/handoff/workspaces/app/status")
            .map(|status| status["status"] == "stopped")
            .unwrap_or(false)
    });

    client
        .delete("/v1/sandboxes/handoff")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_handoff_nobody_claims_runs_on_release() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-lease-handoff-timeout");
    let socket_dir = state_dir("enclave-int-lease-handoff-timeout-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&["--sweep-interval-secs", "1"]);
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/lonely",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/lonely/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");
    let bound = client
        .acquire_bound_lease(
            &json!({ "sandbox": "lonely", "workspace": "app" }),
            "gone-holder",
            60_000,
            &json!({ "workspaces": "stop" }),
        )
        .expect("acquire bound lease");
    assert!(!bound.lease_id().is_empty());

    let pid = daemon.pid();
    daemon.cli_ok(&["daemon", "stop"]);
    wait_for_exit(pid);
    drop(bound);
    daemon.start_with_env(
        &[("ENCLAVE_LEASE_HANDOFF_MS", "300")],
        &["--sweep-interval-secs", "1"],
    );

    let client = Client::new(&socket);
    wait_until(Duration::from_secs(15), || {
        client
            .get("/v1/sandboxes/lonely/workspaces/app/status")
            .map(|status| status["status"] == "stopped")
            .unwrap_or(false)
    });
    wait_until(Duration::from_secs(10), || {
        std::fs::read_to_string(state.join("events.jsonl"))
            .map(|journal| journal.contains("handoff_timeout"))
            .unwrap_or(false)
    });

    client
        .delete("/v1/sandboxes/lonely")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn teardown_waits_for_leases_when_asked() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-lease-wait");
    let socket_dir = state_dir("enclave-int-lease-wait-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    for sandbox in ["patient", "impatient"] {
        client
            .put(
                &format!("/v1/sandboxes/{sandbox}"),
                Some(&json!({
                    "bootstrap_method": "cached_rootfs",
                    "suite": "bookworm"
                })),
            )
            .expect("ensure sandbox");
    }

    client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "patient" },
                "holder": "brief",
                "ttl_ms": 400,
            })),
        )
        .expect("acquire brief lease");
    client
        .request(
            enclave_protocol::http::Method::Delete,
            "/v1/sandboxes/patient",
            Some(&json!({ "wait_for_leases_ms": 5000 })),
            None,
        )
        .expect("teardown waits out the lease");
    assert!(client.get("/v1/sandboxes/patient").is_err());

    let lease = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "impatient" },
                "holder": "stubborn",
                "ttl_ms": 60_000,
            })),
        )
        .expect("acquire stubborn lease");
    let busy = client
        .request(
            enclave_protocol::http::Method::Delete,
            "/v1/sandboxes/impatient",
            Some(&json!({ "wait_for_leases_ms": 200 })),
            None,
        )
        .expect_err("a short wait must still fail");
    assert_eq!(busy.code(), Some(ErrorCode::SandboxBusy), "{busy}");
    client
        .delete(&format!(
            "/v1/leases/{}",
            lease["lease_id"].as_str().expect("lease id")
        ))
        .expect("release the stubborn lease");
    client
        .delete("/v1/sandboxes/impatient")
        .expect("destroy sandbox");

    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn project_leases_attach_and_ttl_leases_are_best_effort() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-lease-project");
    let socket_dir = state_dir("enclave-int-lease-project-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);

    let lease = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "project": "default" },
                "holder": "project-holder",
                "ttl_ms": 60_000,
            })),
        )
        .expect("acquire project lease");
    assert_eq!(lease["target"]["project"], "default");
    assert_eq!(lease["best_effort"], true);

    let foreign = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "project": "somewhere-else" },
                "holder": "project-holder",
            })),
        )
        .expect_err("a lease cannot attach to another project");
    assert_eq!(
        foreign.code(),
        Some(ErrorCode::InvalidArgument),
        "{foreign}"
    );

    client
        .delete(&format!(
            "/v1/leases/{}",
            lease["lease_id"].as_str().expect("lease id")
        ))
        .expect("release the project lease");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn wait_for_exit(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "daemon pid {pid} did not exit after stop"
    );
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn sigkill_of_a_lease_holder_runs_on_release_within_one_second() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-lease-sigkill");
    let socket_dir = state_dir("enclave-int-lease-sigkill-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/doomed",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/doomed/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");

    let mut holder = std::process::Command::new("python3")
        .arg("-c")
        .arg(HOLDER_SCRIPT)
        .arg(&socket)
        .arg("doomed")
        .arg("app")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn the lease holder");
    let mut lease_id = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(holder.stdout.take().expect("holder stdout")),
        &mut lease_id,
    )
    .expect("read the lease id");
    assert!(!lease_id.trim().is_empty(), "the holder acquired no lease");

    let killed_at = Instant::now();
    let result = unsafe { libc::kill(holder.id() as i32, libc::SIGKILL) };
    assert_eq!(result, 0, "SIGKILL the holder");
    let _ = holder.wait();
    wait_until(Duration::from_secs(10), || {
        client
            .get("/v1/sandboxes/doomed/workspaces/app/status")
            .map(|status| status["status"] == "stopped")
            .unwrap_or(false)
    });
    assert!(
        killed_at.elapsed() < Duration::from_secs(1),
        "on_release took {:?} after SIGKILL",
        killed_at.elapsed()
    );

    client
        .delete("/v1/sandboxes/doomed")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

const HOLDER_SCRIPT: &str = r#"
import json
import socket
import sys
import time

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(sys.argv[1])
body = json.dumps({
    "target": {"sandbox": sys.argv[2], "workspace": sys.argv[3]},
    "holder": "sigkill-holder",
    "ttl_ms": 60000,
    "on_release": {"workspaces": "stop"},
    "bind": True,
}).encode()
sock.sendall(
    b"POST /v1/leases HTTP/1.1\r\nHost: enclave\r\nEnclave-Protocol: 1\r\n"
    b"Content-Type: application/json\r\nContent-Length: " + str(len(body)).encode()
    + b"\r\n\r\n" + body
)
data = b""
while b"\r\n\r\n" not in data:
    data += sock.recv(4096)
head, rest = data.split(b"\r\n\r\n", 1)
length = int([line for line in head.decode().split("\r\n")
              if line.lower().startswith("content-length")][0].split(":")[1])
while len(rest) < length:
    rest += sock.recv(4096)
print(json.loads(rest)["data"]["lease_id"], flush=True)
time.sleep(60)
"#;
