//! Ingress source filtering for published ports.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root, namespaces, and iptables"]
fn published_ports_apply_workspace_ingress_sources() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-publish-filter");
    let socket_dir = state_dir("enclave-int-publish-filter-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/filter",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/filter/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    exec(
        &client,
        "while true; do nc -l -p 18081 -e /bin/cat; done",
        true,
    );
    let ready = exec(&client, "nc -w 2 127.0.0.1 18081", false);
    assert_eq!(ready["exit_code"], 0, "listener did not start: {ready}");

    let host_port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("free port");
        listener.local_addr().expect("address").port()
    };
    client
        .post(
            "/v1/sandboxes/filter/workspaces/app/ports",
            Some(&json!({ "spec": format!("127.0.0.1:{host_port}:18081/tcp") })),
        )
        .expect("publish port");
    assert!(
        exchange(host_port),
        "the default policy should allow a published port"
    );

    client
        .put(
            "/v1/sandboxes/filter/workspaces/app/network",
            Some(&json!({
                "network": {
                    "ingress": [{
                        "from": ["192.0.2.0/24"],
                        "ports": [18081],
                        "protocol": "tcp"
                    }]
                }
            })),
        )
        .expect("set denying ingress");
    assert!(
        !exchange(host_port),
        "the ingress source rule should deny the peer"
    );

    client
        .put(
            "/v1/sandboxes/filter/workspaces/app/network",
            Some(&json!({
                "network": {
                    "ingress": [{
                        "from": ["127.0.0.1/32"],
                        "ports": [18081],
                        "protocol": "tcp"
                    }]
                }
            })),
        )
        .expect("set allowing ingress");
    assert!(
        exchange(host_port),
        "the matching ingress source should allow the peer"
    );

    client
        .delete("/v1/sandboxes/filter")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn exec(client: &Client, shell: &str, background: bool) -> serde_json::Value {
    client
        .post(
            "/v1/sandboxes/filter/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", shell],
                "cwd": "/home",
                "background": background,
                "keep_running": background
            })),
        )
        .expect("exec")
}

fn exchange(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(500),
    ) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    if stream.write_all(b"ping\n").is_err() {
        return false;
    }
    let mut buffer = [0_u8; 16];
    matches!(stream.read(&mut buffer), Ok(read) if read > 0)
}
