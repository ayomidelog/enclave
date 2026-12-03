//! One project cannot occupy the whole exec pool while another is waiting.

use std::path::Path;
use std::time::{Duration, Instant};

use enclave_client::legacy::{send_request, LegacyConfig};
use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_busy_project_does_not_starve_another_projects_exec() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-project-fairness");
    let socket_dir = state_dir("enclave-int-project-fairness-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_env(&[("ENCLAVE_EXEC_WORKERS", "4")], &["--metrics-enabled"]);
    let socket = socket_dir.join("manager.sock");

    let admin = Client::new(&socket).with_project("default");
    for project in ["alpha", "beta"] {
        admin
            .post("/v1/projects", Some(&json!({ "name": project })))
            .expect("create project");
        Client::new(&socket)
            .with_project(project)
            .put(
                &format!("/v1/sandboxes/{project}-box"),
                Some(&json!({
                    "bootstrap_method": "cached_rootfs",
                    "suite": "bookworm"
                })),
            )
            .expect("ensure sandbox");
        Client::new(&socket)
            .with_project(project)
            .put(
                &format!("/v1/sandboxes/{project}-box/workspaces/app"),
                Some(&json!({ "start": true })),
            )
            .expect("ensure workspace");
    }

    let alpha: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn({
                let socket = socket.clone();
                move || slow_exec(&socket, "alpha")
            })
        })
        .collect();
    std::thread::sleep(Duration::from_secs(1));

    let metrics = admin
        .get_text("/v1/metrics")
        .expect("scrape project queues");
    let alpha_depth = metrics
        .lines()
        .find_map(|line| {
            line.strip_prefix("enclave_project_queue_depth{project=\"alpha\",class=\"exec\"} ")
                .and_then(|value| value.parse::<u64>().ok())
        })
        .unwrap_or(0);
    assert!(
        alpha_depth > 0,
        "alpha exec backlog was not reported: {metrics}"
    );

    let started = Instant::now();
    let beta = send_request(
        &socket,
        "workspace.exec",
        json!({
            "sandbox": "beta-box",
            "workspace": "app",
            "command": ["/bin/sh", "-c", "printf beta-ok"]
        }),
        &legacy("beta"),
    )
    .expect("beta exec");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "beta waited {elapsed:?} behind the alpha backlog: {beta}"
    );

    for thread in alpha {
        thread
            .join()
            .expect("alpha exec thread")
            .expect("alpha exec");
    }

    for project in ["alpha", "beta"] {
        Client::new(&socket)
            .with_project(project)
            .delete(&format!("/v1/sandboxes/{project}-box"))
            .expect("destroy project sandbox");
    }
    drop(daemon);
    let _ = std::fs::remove_dir_all(socket_dir);
    let _ = std::fs::remove_dir_all(state);
}

fn slow_exec(socket: &Path, project: &str) -> anyhow::Result<serde_json::Value> {
    send_request(
        socket,
        "workspace.exec",
        json!({
            "sandbox": format!("{project}-box"),
            "workspace": "app",
            "command": ["/bin/busybox", "sleep", "6"],
            "scrub": false
        }),
        &legacy(project),
    )
}

fn legacy(project: &str) -> LegacyConfig {
    LegacyConfig::new(Duration::from_secs(120), Duration::from_secs(30))
        .max_response_bytes(1024 * 1024)
        .with_project(project)
}
