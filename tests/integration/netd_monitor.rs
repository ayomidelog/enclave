//! Monitor DNS: opt-in visibility with no behavior change (N0 acceptance).
//!
//! A workspace with monitor mode on resolves through `enclave-netd`, every
//! queried name lands in the decision log, and answers are byte-identical
//! to direct resolution. Turning monitor off restores the plain resolver.

use base64::Engine;
use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

/// The real `enclave-netd` binary. Referencing it here makes cargo build it
/// before this test runs, so the daemon under test always has a sibling to
/// spawn — no `cargo build` ordering assumptions.
fn netd_binary() -> String {
    let path = env!("CARGO_BIN_EXE_enclave-netd");
    assert!(
        std::path::Path::new(path).is_file(),
        "enclave-netd binary missing at {path}"
    );
    path.to_string()
}

fn exec(client: &Client, argv: &[&str]) -> (bool, String) {
    let response: serde_json::Value = client
        .post(
            "/v1/sandboxes/netmon/workspaces/app/exec",
            Some(&json!({ "argv": argv })),
        )
        .expect("exec");
    let mut output = String::new();
    for key in ["stdout_base64", "stderr_base64"] {
        if let Some(encoded) = response[key].as_str() {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                output.push_str(&String::from_utf8_lossy(&decoded));
            }
        }
    }
    (response["exit_code"].as_i64().unwrap_or(-1) == 0, output)
}

fn resolv_conf(client: &Client) -> String {
    exec(client, &["cat", "/etc/resolv.conf"]).1
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn monitor_mode_logs_every_name_without_changing_answers() {
    if !root_only() {
        return;
    }
    let netd = netd_binary();
    let state = state_dir("enclave-int-netd-monitor");
    let socket_dir = state_dir("enclave-int-netd-monitor-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_env(&[("ENCLAVE_NETD_BIN", netd.as_str())], &[]);
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/netmon",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/netmon/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    // Baseline: plain resolver, no monitor address.
    let before = resolv_conf(&client);
    assert!(
        !before.contains("10.200.0.2"),
        "monitor must be off by default: {before}"
    );

    // Opt in: live resolv.conf flips to the monitor resolver.
    let toggled = client
        .post(
            "/v1/sandboxes/netmon/workspaces/app/network/monitor",
            Some(&json!({ "on": true })),
        )
        .expect("monitor on");
    assert_eq!(toggled["monitor"], true);
    assert_eq!(toggled["resolver"], "10.200.0.2");
    let pointed = resolv_conf(&client);
    assert!(
        pointed.contains("nameserver 10.200.0.2"),
        "resolv.conf must point at netd: {pointed}"
    );

    // Resolution works through the monitor and is logged. The upstream
    // answers vary by network (round-robin), so the test asserts shape,
    // not addresses; byte-identical relay is pinned by the netd unit and
    // binary tests instead.
    let (ok, output) = exec(&client, &["busybox", "nslookup", "example.com"]);
    assert!(ok, "monitor DNS must resolve: {output}");
    assert!(
        output.contains("Name:\texample.com") && output.contains("Address:"),
        "answer intact: {output}"
    );

    let log: serde_json::Value = client
        .get("/v1/network/log?workspace=app&limit=10")
        .expect("network log");
    let entries = log["entries"].as_array().expect("entries array");
    let seen = entries.iter().any(|entry| {
        entry["name"] == "example.com"
            && entry["verdict"] == "allow"
            && entry["tier"] == "T2"
            && entry["workspace"] == "app"
    });
    assert!(seen, "queried name must be logged: {log}");

    let summary: serde_json::Value = client
        .get("/v1/network/summary?workspace=app")
        .expect("network summary");
    assert!(
        summary["total"].as_u64().unwrap_or(0) >= 1,
        "summary must count the query: {summary}"
    );
    assert!(
        summary["top_names"]
            .as_array()
            .expect("top names")
            .iter()
            .any(|row| row["name"] == "example.com"),
        "summary must list the name: {summary}"
    );

    // CLI reads the same store.
    let logged = daemon.cli(&["network", "log", "app", "--limit", "5"]);
    assert!(logged.status.success(), "network log CLI must succeed");
    assert!(
        String::from_utf8_lossy(&logged.stdout).contains("example.com"),
        "CLI must show the logged name"
    );

    // Opt out: plain resolver restored.
    let toggled = client
        .post(
            "/v1/sandboxes/netmon/workspaces/app/network/monitor",
            Some(&json!({ "on": false })),
        )
        .expect("monitor off");
    assert_eq!(toggled["monitor"], false);
    let restored = resolv_conf(&client);
    assert!(
        !restored.contains("10.200.0.2"),
        "resolv.conf must be restored: {restored}"
    );

    client
        .delete("/v1/sandboxes/netmon")
        .expect("destroy sandbox");
    daemon.cli_ok(&["daemon", "stop"]);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}
