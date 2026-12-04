//! The opt-in Prometheus scrape endpoint.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use enclave_client::Client;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn metrics_expose_operations_plugins_and_queue_state_when_enabled() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-metrics");
    let socket_dir = state_dir("enclave-int-metrics-socket");
    prepare_cached_rootfs(&state, "bookworm");
    install_allow_plugin(&state);

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_args(&["--metrics-enabled"]);
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/metrics",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/metrics/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let first = client.get_text("/v1/metrics").expect("scrape metrics");
    assert!(first.contains("enclave_up 1"), "{first}");
    assert!(first.contains("enclave_active_workspaces 1"), "{first}");
    assert!(
        first.contains("enclave_queue_depth{class=\"control\"} 0"),
        "{first}"
    );
    assert!(
        first
            .contains("enclave_operations_total{kind=\"workspace.ensure\",result=\"succeeded\"} 1"),
        "{first}"
    );
    assert!(
        first.contains("enclave_operation_duration_seconds_count{kind=\"workspace.ensure\"} 1"),
        "{first}"
    );
    assert!(
        first.contains("enclave_plugin_calls_total{plugin=\"metrics-allow\",outcome=\"allow\"} 1"),
        "{first}"
    );
    assert!(
        first.contains("enclave_plugin_call_duration_seconds_count{plugin=\"metrics-allow\"} 1"),
        "{first}"
    );
    assert_positive_gauge(&first, "enclave_audit_entries");
    assert_positive_gauge(&first, "enclave_event_buffer_events");

    let second = client
        .get_text("/v1/metrics")
        .expect("scrape metrics again");
    assert!(
        second
            .contains("enclave_operations_total{kind=\"workspace.ensure\",result=\"succeeded\"} 1"),
        "scraping must not count as an operation: {second}"
    );

    let lease = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "metrics", "workspace": "app" },
                "holder": "metrics-test",
                "ttl_ms": 60_000,
                "on_release": { "workspaces": "keep" }
            })),
        )
        .expect("acquire lease");
    let lease_id = lease["lease_id"].as_str().expect("lease id");
    client
        .delete(&format!("/v1/leases/{lease_id}"))
        .expect("release lease");
    let third = client
        .get_text("/v1/metrics")
        .expect("scrape lease metrics");
    assert!(
        third.contains("enclave_lease_events_total{event=\"acquired\"} 1"),
        "{third}"
    );
    assert!(
        third.contains("enclave_lease_events_total{event=\"released\"} 1"),
        "{third}"
    );
    assert!(
        third.contains("enclave_reconciler_repairs_total"),
        "{third}"
    );
    assert_positive_gauge(&third, "enclave_disk_free_bytes");

    client
        .delete("/v1/sandboxes/metrics")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and a daemon host"]
fn the_metrics_endpoint_is_hidden_unless_enabled() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-metrics-disabled");
    let socket_dir = state_dir("enclave-int-metrics-disabled-socket");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    let error = client
        .get_text("/v1/metrics")
        .expect_err("metrics must be hidden by default");
    assert_eq!(error.code(), Some(ErrorCode::PathNotFound), "{error}");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

fn install_allow_plugin(state: &std::path::Path) {
    let directory = state.join("plugins/metrics");
    fs::create_dir_all(&directory).expect("plugin directory");
    let script = directory.join("allow.sh");
    fs::write(
        &script,
        "#!/bin/sh\nread line\nprintf '%s\\n' '{\"result\":{\"decision\":\"allow\"}}'\n",
    )
    .expect("plugin script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        directory.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"metrics-allow\"\nversion = \"0.1.0\"\nkind = \"policy\"\ncommand = \"/bin/sh\"\nargs = [\"{}\"]\ntimeout_secs = 5\n",
            script.display()
        ),
    )
    .expect("plugin manifest");
}

fn assert_positive_gauge(body: &str, name: &str) {
    let value = body
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(0);
    assert!(value > 0, "{name} is not positive:\n{body}");
}
