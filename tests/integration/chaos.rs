//! Chaos: SIGKILL the daemon mid-operation, then prove recovery.
//!
//! Each iteration kills the daemon during a different operation (exec,
//! snapshot, clone) and restarts it on the same state. The invariants after
//! every kill: the daemon answers, the registry loads, the audit chain
//! verifies, and the workspace is drivable again. Bounded for CI via
//! CHAOS_ITERS (default 3 per victim).

use std::time::Duration;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn iters() -> usize {
    std::env::var("CHAOS_ITERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3)
        .clamp(1, 20)
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn sigkill_during_lifecycle_recovers_cleanly() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-chaos");
    let socket_dir = state_dir("enclave-int-chaos-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/chaos",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/chaos/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    for iteration in 0..iters() {
        kill_during_exec(&client, &mut daemon, &socket_dir, iteration);
        check_invariants(&client, iteration, "exec");
        kill_during_snapshot(&client, &mut daemon, &socket_dir, iteration);
        check_invariants(&client, iteration, "snapshot");
        kill_during_clone(&client, &mut daemon, &socket_dir, iteration);
        check_invariants(&client, iteration, "clone");
    }

    // The SIGKILLed daemon's sleep may still be running untracked by the new
    // daemon; reap it through the cgroup so destroy finds nothing busy.
    reap_chaos_cgroups();
    client
        .delete("/v1/sandboxes/chaos")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn kill_during_exec(
    client: &Client,
    daemon: &mut TestDaemon,
    socket_dir: &std::path::Path,
    iteration: usize,
) {
    let socket = socket_dir.join("manager.sock");
    let worker = std::thread::spawn(move || {
        let client = Client::new(socket);
        client.post(
            "/v1/sandboxes/chaos/workspaces/app/exec",
            Some(&json!({ "argv": ["/bin/sh", "-c", "sleep 20"], "cwd": "/home" })),
        )
    });
    wait_for_exec_start(client, iteration);
    daemon.kill();
    let _ = worker.join();
    daemon.start();
}

fn kill_during_snapshot(
    client: &Client,
    daemon: &mut TestDaemon,
    socket_dir: &std::path::Path,
    iteration: usize,
) {
    let name = format!("chaos-{iteration}");
    client
        .post(
            "/v1/sandboxes/chaos/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "i=0; while [ $i -lt 400 ]; do echo payload-$i >> /home/pad.txt; i=$((i+1)); done"],
                "cwd": "/home",
            })),
        )
        .expect("pad workspace");
    let socket = socket_dir.join("manager.sock");
    let worker = std::thread::spawn(move || {
        let client = Client::new(socket);
        client.post(
            "/v1/sandboxes/chaos/workspaces/app/snapshots",
            Some(&json!({ "name": name })),
        )
    });
    std::thread::sleep(Duration::from_millis(300));
    daemon.kill();
    let _ = worker.join();
    daemon.start();
}

fn kill_during_clone(
    _client: &Client,
    daemon: &mut TestDaemon,
    socket_dir: &std::path::Path,
    iteration: usize,
) {
    let socket = socket_dir.join("manager.sock");
    let name = format!("chaos-clone-{iteration}");
    let worker = std::thread::spawn(move || {
        let client = Client::new(socket);
        client.post(
            "/v1/sandboxes/chaos/workspaces/app/clone",
            Some(&json!({ "as": name })),
        )
    });
    std::thread::sleep(Duration::from_millis(300));
    daemon.kill();
    let _ = worker.join();
    daemon.start();
}

fn wait_for_exec_start(client: &Client, iteration: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let jobs: serde_json::Value = client
            .get("/v1/sandboxes/chaos/workspaces/app/jobs")
            .unwrap_or(serde_json::Value::Null);
        let running = jobs.as_array().map(Vec::len).unwrap_or(0);
        if running > 0 {
            return;
        }
        // Fall back to timing once: the sleep may finish listing before the
        // kill lands, which still exercises kill-during-quiescence.
        if std::time::Instant::now() > deadline {
            eprintln!("chaos iteration {iteration}: exec not observed, killing anyway");
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn reap_chaos_cgroups() {
    for entry in std::fs::read_dir("/sys/fs/cgroup").unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("enclave-sb-chaos-") {
            continue;
        }
        for workspace in std::fs::read_dir(&path).unwrap().flatten() {
            reap_procs(&workspace.path().join("cgroup.procs"));
        }
        reap_procs(&path.join("cgroup.procs"));
    }
    std::thread::sleep(Duration::from_millis(500));
}

fn reap_procs(procs: &std::path::Path) {
    let Ok(list) = std::fs::read_to_string(procs) else {
        return;
    };
    for pid in list
        .split_whitespace()
        .filter_map(|pid| pid.parse::<i32>().ok())
    {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}

fn check_invariants(client: &Client, iteration: usize, victim: &str) {
    let info: serde_json::Value = client.get("/v1/daemon").expect("daemon answers");
    assert!(
        info["daemon_version"].is_string(),
        "iteration {iteration}/{victim}: daemon info"
    );
    let status: serde_json::Value = client
        .get("/v1/sandboxes/chaos/workspaces/app/status")
        .expect("workspace status");
    assert!(status.is_object(), "iteration {iteration}/{victim}: status");
    let verify: serde_json::Value = client.get("/v1/audit/verify").expect("audit verify");
    assert_eq!(
        verify["ok"], true,
        "iteration {iteration}/{victim}: audit chain verifies"
    );
    let echo: serde_json::Value = client
        .post(
            "/v1/sandboxes/chaos/workspaces/app/exec",
            Some(&json!({ "argv": ["/bin/sh", "-c", "echo alive"], "cwd": "/home" })),
        )
        .expect("workspace drivable");
    assert_eq!(
        echo["exit_code"], 0,
        "iteration {iteration}/{victim}: exec after kill"
    );
}
