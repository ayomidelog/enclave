//! Live nft enforcement, DNS proxy verdicts, counters, and the network log.
//!
//! The policy must actually move packets: open DNS first as a control, then
//! deny everything and watch resolution fail, then allow one FQDN through the
//! proxy and fetch it over plain HTTP while another name stays refused and a
//! blocked IP stays dark.

use base64::Engine;
use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn nft_policy_blocks_allows_and_logs() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-network-enforcement");
    let socket_dir = state_dir("enclave-int-network-enforcement-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/netpol",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/netpol/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let summary: serde_json::Value = client
        .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
        .expect("network summary");
    assert_eq!(summary["backend"], "nft");
    assert_eq!(summary["running"], true);

    let control = exec(&client, &["busybox", "nslookup", "example.com"], None);
    assert!(
        control.success,
        "open policy must resolve: {}",
        control.output
    );

    set_policy(
        &client,
        json!({
            "default": "deny",
            "egress": [{"to": ["example.com"], "ports": [80, 443], "protocol": "tcp"}],
            "dns": {"mode": "proxy", "log_queries": true},
        }),
    );
    let proxied = exec(&client, &["busybox", "nslookup", "example.com"], None);
    assert!(
        proxied.success,
        "proxy must resolve the allowed name: {}",
        proxied.output
    );
    let address = first_ipv4(&proxied.output).expect("allowed name resolves to IPv4");
    let refused = exec(&client, &["busybox", "nslookup", "refused.invalid"], None);
    assert!(
        !refused.success,
        "proxy must refuse other names: {}",
        refused.output
    );
    let connect = exec(
        &client,
        &["busybox", "nc", "-w", "5", address.as_str(), "80"],
        None,
    );
    assert!(
        connect.success,
        "allowed TCP must connect: {}",
        connect.output
    );
    let url = format!("http://{address}/");
    let fetch = exec(
        &client,
        &[
            "busybox",
            "wget",
            "-T",
            "10",
            "-O",
            "-",
            "--header",
            "Host: example.com",
            url.as_str(),
        ],
        None,
    );
    assert!(
        fetch.success && fetch.output.contains("Example Domain"),
        "allowed HTTP must round-trip: {}",
        fetch.output
    );
    let blocked = exec(
        &client,
        &["busybox", "nc", "-w", "3", "203.0.113.1", "80"],
        None,
    );
    assert!(!blocked.success, "blocked IP must not connect");

    let after: serde_json::Value = client
        .get("/v1/sandboxes/netpol/workspaces/app/network/summary")
        .expect("summary after traffic");
    assert!(
        after["counters"]["allowed_packets"].as_u64().unwrap_or(0) > 0,
        "allowed counter must move: {after}"
    );
    assert!(
        after["counters"]["denied_packets"].as_u64().unwrap_or(0) > 0,
        "denied counter must move: {after}"
    );

    let log: serde_json::Value = client
        .get("/v1/sandboxes/netpol/workspaces/app/network/log?verdict=deny&limit=50")
        .expect("deny log");
    assert!(
        log.as_array().is_some_and(|entries| entries
            .iter()
            .any(|entry| entry["name"] == "refused.invalid")),
        "refused name must be logged: {log}"
    );
    let allowed_log: serde_json::Value = client
        .get("/v1/sandboxes/netpol/workspaces/app/network/log?verdict=allow&limit=50")
        .expect("allow log");
    assert!(
        allowed_log
            .as_array()
            .is_some_and(|entries| entries.iter().any(|entry| entry["name"] == "example.com")),
        "allowed query must be logged with log_queries: {allowed_log}"
    );

    set_policy(&client, json!({"preset": "internet-no-lan"}));
    let relan = exec(&client, &["busybox", "nslookup", "example.com"], None);
    assert!(
        relan.success,
        "preset swap must restore DNS: {}",
        relan.output
    );

    client
        .delete("/v1/sandboxes/netpol")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn rate_limits_install_conn_and_bandwidth_rules() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-network-limits");
    let socket_dir = state_dir("enclave-int-network-limits-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/limits",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/limits/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    client
        .put(
            "/v1/sandboxes/limits/workspaces/app/network",
            Some(&json!({ "network": {
                "limits": {"egress_bps": 80_000_000, "max_connections": 16},
            } })),
        )
        .expect("set limits policy");
    let runtime: serde_json::Value = client
        .get("/v1/sandboxes/limits/workspaces/app/runtime")
        .expect("runtime");
    let pid = runtime["runtime_pid"].as_u64().expect("runtime pid");
    let output = std::process::Command::new("nsenter")
        .arg("-t")
        .arg(pid.to_string())
        .arg("-n")
        .arg("nft")
        .args(["list", "table", "inet", "enclave_ws"])
        .output()
        .expect("list nft table");
    let table = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        table.contains("ct count over 16"),
        "conn cap must be installed: {table}"
    );
    assert!(
        table.contains("limit rate over"),
        "bandwidth cap must be installed: {table}"
    );
    let summary: serde_json::Value = client
        .get("/v1/sandboxes/limits/workspaces/app/network/summary")
        .expect("summary");
    assert_eq!(summary["requires_rules"], true);

    client
        .delete("/v1/sandboxes/limits")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

struct ExecResult {
    success: bool,
    output: String,
}

fn exec(client: &Client, argv: &[&str], stdin_text: Option<&str>) -> ExecResult {
    let mut body = json!({ "argv": argv });
    if let Some(text) = stdin_text {
        body["stdin"] = json!({
            "inline_base64": base64::engine::general_purpose::STANDARD.encode(text)
        });
    }
    let response: serde_json::Value = client
        .post("/v1/sandboxes/netpol/workspaces/app/exec", Some(&body))
        .expect("exec");
    let mut output = String::new();
    for key in ["stdout_base64", "stderr_base64"] {
        if let Some(encoded) = response[key].as_str() {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                output.push_str(&String::from_utf8_lossy(&decoded));
            }
        }
    }
    ExecResult {
        success: response["exit_code"].as_i64().unwrap_or(-1) == 0,
        output,
    }
}

fn first_ipv4(output: &str) -> Option<String> {
    let mut words = output.split_whitespace().peekable();
    while let Some(word) = words.next() {
        if word != "Address:" {
            continue;
        }
        if let Some(candidate) = words.next() {
            if candidate.contains(':') {
                continue;
            }
            let parts: Vec<&str> = candidate.split('.').collect();
            if parts.len() == 4 && parts.iter().all(|part| part.parse::<u8>().is_ok()) {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn set_policy(client: &Client, network: serde_json::Value) {
    client
        .put(
            "/v1/sandboxes/netpol/workspaces/app/network",
            Some(&json!({ "network": network })),
        )
        .expect("set network policy");
}
