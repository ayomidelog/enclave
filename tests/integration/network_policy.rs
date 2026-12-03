//! Live egress policy enforcement inside a workspace network namespace.

use std::process::Command;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges, namespaces, and iptables"]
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

    let denied = nsenter_iptables(pid, &["-S", "ENCLAVE_EGRESS"]);
    assert!(
        denied.contains("-j DROP"),
        "the deny policy must install a DROP rule: {denied}"
    );

    nsenter_iptables(
        pid,
        &["-A", "OUTPUT", "-p", "tcp", "--dport", "9", "-j", "DROP"],
    );
    client
        .put(
            "/v1/sandboxes/policy-test/workspaces/app/network",
            Some(&json!({ "network": {
                "default": "deny",
                "egress": [{"action": "allow", "to": ["203.0.113.0/24"], "ports": [443], "protocol": "tcp"}]
            } })),
        )
        .expect("replace policy");
    let replaced = nsenter_iptables(pid, &["-S", "ENCLAVE_EGRESS"]);
    assert!(
        replaced.contains("-d 203.0.113.0/24 -p tcp -m tcp --dport 443 -j ACCEPT"),
        "the replaced policy must install the new rule: {replaced}"
    );
    let output = nsenter_iptables(pid, &["-S", "OUTPUT"]);
    assert!(
        output.contains("--dport 9 -j DROP"),
        "replacing the policy must keep foreign rules: {output}"
    );
    assert_eq!(
        output.matches("-j ENCLAVE_EGRESS").count(),
        1,
        "replacing the policy must leave exactly one jump: {output}"
    );

    client
        .put(
            "/v1/sandboxes/policy-test/workspaces/app/network",
            Some(&json!({ "network": { "default": "allow" } })),
        )
        .expect("allow policy");
    let allowed = nsenter_iptables(pid, &["-S", "ENCLAVE_EGRESS"]);
    assert!(
        !allowed.contains("-j DROP"),
        "the allow policy must remove the deny rule: {allowed}"
    );

    client
        .delete("/v1/sandboxes/policy-test")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn nsenter_iptables(pid: u64, args: &[&str]) -> String {
    let output = Command::new("nsenter")
        .arg("-t")
        .arg(pid.to_string())
        .arg("-n")
        .arg("iptables")
        .args(args)
        .output()
        .expect("run nsenter iptables");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
