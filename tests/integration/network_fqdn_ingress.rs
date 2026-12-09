//! FQDN egress and ingress source policy, verified live.

use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root, namespaces, iptables, and outbound DNS/HTTP"]
fn fqdn_egress_allows_only_the_resolved_host() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-fqdn-egress");
    let socket_dir = state_dir("enclave-int-fqdn-egress-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/fqdn",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/fqdn/workspaces/app",
            Some(&json!({
                "network": {
                    "default": "deny",
                    "egress": [{
                        "action": "allow",
                        "to": ["deb.debian.org"],
                        "ports": [80],
                        "protocol": "tcp"
                    }]
                }
            })),
        )
        .expect("ensure workspace");

    let allowed = exec(
        &client,
        "fqdn",
        "app",
        "wget -q -O /dev/null --timeout=5 http://deb.debian.org/",
    );
    assert_eq!(
        allowed["exit_code"], 0,
        "resolved FQDN should be reachable: {allowed}"
    );
    let denied = exec(
        &client,
        "fqdn",
        "app",
        "wget -q -O /dev/null --timeout=3 http://1.1.1.1/",
    );
    assert_ne!(
        denied["exit_code"], 0,
        "an IP outside the FQDN group must be denied: {denied}"
    );

    client
        .delete("/v1/sandboxes/fqdn")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root, namespaces, and iptables"]
fn ingress_source_rules_deny_then_allow_the_host() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-ingress");
    let socket_dir = state_dir("enclave-int-ingress-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/ingress",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/ingress/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    let metadata =
        enclave::workspace::workspace_metadata(&state, "ingress", "app").expect("metadata");
    let address = metadata.assigned_ip.expect("workspace address");
    let target: SocketAddr = format!("{address}:18080").parse().expect("address");
    let response_rule = HostInputRule::allow(&address, 18080);
    client
        .post(
            "/v1/sandboxes/ingress/workspaces/app/exec",
            Some(&json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "while true; do nc -l -p 18080 -e /bin/cat; done"
                ],
                "background": true,
                "keep_running": true
            })),
        )
        .expect("start listener");
    let ready = exec(&client, "ingress", "app", "nc -w 2 127.0.0.1 18080");
    assert_eq!(ready["exit_code"], 0, "listener did not start: {ready}");

    client
        .put(
            "/v1/sandboxes/ingress/workspaces/app/network",
            Some(&json!({
                "network": {
                    "ingress": [{
                        "from": ["10.200.0.99/32"],
                        "ports": [18080],
                        "protocol": "tcp"
                    }]
                }
            })),
        )
        .expect("deny host ingress");
    assert!(
        TcpStream::connect_timeout(&target, Duration::from_millis(500)).is_err(),
        "ingress default must deny the host source"
    );

    client
        .put(
            "/v1/sandboxes/ingress/workspaces/app/network",
            Some(&json!({
                "network": {
                    "ingress": [{
                        "from": ["10.200.0.1/32"],
                        "ports": [18080],
                        "protocol": "tcp"
                    }]
                }
            })),
        )
        .expect("allow host ingress");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect_timeout(&target, Duration::from_millis(500)).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "allowed ingress source could not connect"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(response_rule);

    client
        .delete("/v1/sandboxes/ingress")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

struct HostInputRule {
    source: String,
    port: u16,
}

impl HostInputRule {
    fn allow(source: &str, port: u16) -> Self {
        let rule = Self {
            source: source.to_string(),
            port,
        };
        let status = std::process::Command::new("iptables")
            .args([
                "-I",
                "INPUT",
                "1",
                "-s",
                &format!("{}/32", rule.source),
                "-d",
                "10.200.0.1/32",
                "-p",
                "tcp",
                "--sport",
                &port.to_string(),
                "-j",
                "ACCEPT",
            ])
            .status()
            .expect("run iptables");
        assert!(status.success(), "iptables input rule failed");
        rule
    }
}

impl Drop for HostInputRule {
    fn drop(&mut self) {
        let _ = std::process::Command::new("iptables")
            .args([
                "-D",
                "INPUT",
                "-s",
                &format!("{}/32", self.source),
                "-d",
                "10.200.0.1/32",
                "-p",
                "tcp",
                "--sport",
                &self.port.to_string(),
                "-j",
                "ACCEPT",
            ])
            .status();
    }
}

fn exec(client: &Client, sandbox: &str, workspace: &str, shell: &str) -> serde_json::Value {
    client
        .post(
            &format!("/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec"),
            Some(&json!({
                "argv": ["/bin/sh", "-c", shell],
                "cwd": "/home"
            })),
        )
        .expect("exec")
}
