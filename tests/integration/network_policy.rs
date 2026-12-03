//! Live policy replacement inside a workspace network namespace.
//!
//! The nft backend owns one table per workspace netns. Replacing the policy
//! swaps that table atomically: the new rules appear whole, rules in tables
//! Enclave does not own survive, and opening the policy removes enforcement.

use std::process::Command;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges, namespaces, and nftables"]
fn workspace_network_policy_denies_then_allows_egress() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-net-policy");
    let socket_dir = state_dir("enclave-int-net-policy-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));

    client
        .put(
            "/v1/sandboxes/policy-test",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/policy-test/workspaces/app",
            Some(&json!({
                "network": { "default": "deny" }
            })),
        )
        .expect("ensure workspace");
    let runtime = client
        .get("/v1/sandboxes/policy-test/workspaces/app/runtime")
        .expect("runtime");
    let pid = runtime["runtime_pid"].as_u64().expect("runtime pid");

    let denied = nsenter_nft(pid, &["list", "table", "inet", "enclave_ws"]);
    assert!(
        denied.contains("drop comment \"enclave-deny\""),
        "the deny policy must install a drop rule: {denied}"
    );

    Command::new("nsenter")
        .arg("-t")
        .arg(pid.to_string())
        .arg("-n")
        .arg("iptables")
        .args(["-A", "OUTPUT", "-p", "tcp", "--dport", "9", "-j", "DROP"])
        .output()
        .expect("run nsenter iptables");
    client
        .put(
            "/v1/sandboxes/policy-test/workspaces/app/network",
            Some(&json!({ "network": {
                "default": "deny",
                "egress": [{"action": "allow", "to": ["203.0.113.0/24"], "ports": [443], "protocol": "tcp"}]
            } })),
        )
        .expect("replace policy");
    let replaced = nsenter_nft(pid, &["list", "table", "inet", "enclave_ws"]);
    assert!(
        replaced.contains("203.0.113.0/24") && replaced.contains("tcp dport 443"),
        "the replaced policy must install the new rule: {replaced}"
    );
    let output = nsenter_stdout(pid, "iptables", &["-S", "OUTPUT"]);
    assert!(
        output.contains("--dport 9 -j DROP"),
        "replacing the policy must keep foreign rules: {output}"
    );

    client
        .put(
            "/v1/sandboxes/policy-test/workspaces/app/network",
            Some(&json!({ "network": { "default": "allow" } })),
        )
        .expect("allow policy");
    let allowed = nsenter_nft(pid, &["list", "tables"]);
    assert!(
        !allowed.contains("enclave_ws"),
        "the allow policy must remove the workspace table: {allowed}"
    );

    client
        .delete("/v1/sandboxes/policy-test")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn nsenter_nft(pid: u64, args: &[&str]) -> String {
    nsenter_stdout(pid, "nft", args)
}

fn nsenter_stdout(pid: u64, program: &str, args: &[&str]) -> String {
    let output = Command::new("nsenter")
        .arg("-t")
        .arg(pid.to_string())
        .arg("-n")
        .arg(program)
        .args(args)
        .output()
        .expect("run nsenter tool");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
