//! End-to-end: the real `enclave-netd` binary enforces a pushed policy.
//!
//! Unprivileged (loopback, ephemeral ports) so it runs in any CI. The test
//! plays the daemon: it pushes a policy over the control socket, answers
//! insertion requests, and asserts the DNS behavior (allow relay with
//! insertion, deny NXDOMAIN without upstreaming, refused insertion failing
//! closed) plus the records behind each.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(300);

fn query_packet(id: u16, name: &[u8], qtype: u16) -> Vec<u8> {
    let mut packet = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    packet.extend_from_slice(name);
    packet.extend_from_slice(&[(qtype >> 8) as u8, qtype as u8, 0x00, 0x01]);
    packet
}

fn fake_upstream() -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind fake udp");
    let addr = udp.local_addr().expect("fake addr");
    udp.set_read_timeout(Some(Duration::from_millis(100)))
        .expect("timeout");
    let flag = running.clone();
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 4096];
        while flag.load(std::sync::atomic::Ordering::Relaxed) {
            let Ok((length, peer)) = udp.recv_from(&mut buffer) else {
                continue;
            };
            let mut response = Vec::from(&buffer[..length]);
            response[2] = 0x81;
            response[3] = 0x80;
            response[7] = 0x01;
            response.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184,
                216, 34,
            ]);
            let _ = udp.send_to(&response, peer);
        }
    });
    (addr, running)
}

fn read_control_line(reader: &mut BufReader<UnixStream>) -> Value {
    let mut line = String::new();
    reader.read_line(&mut line).expect("control line");
    serde_json::from_str(&line).expect("control json")
}

fn send_op(writer: &mut UnixStream, op: &Value) {
    let mut line = serde_json::to_string(op).expect("encode op");
    line.push('\n');
    writer.write_all(line.as_bytes()).expect("send op");
}

fn ask(dns: SocketAddr, id: u16, name: &[u8]) -> Vec<u8> {
    let udp = UdpSocket::bind("127.0.0.1:0").expect("client udp");
    udp.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    udp.send_to(&query_packet(id, name, 1), dns)
        .expect("send query");
    let mut buffer = vec![0u8; 4096];
    let (length, _) = udp.recv_from(&mut buffer).expect("recv answer");
    buffer[..length].to_vec()
}

#[test]
fn binary_enforces_pushed_policy_with_daemon_insertions() {
    let (upstream, running) = fake_upstream();
    let dir = std::env::temp_dir().join(format!("enclave-netd-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let control_path = dir.join("control.sock");

    let mut netd = std::process::Command::new(env!("CARGO_BIN_EXE_enclave-netd"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            &upstream.to_string(),
            "--control",
            control_path.to_str().unwrap(),
        ])
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn netd");

    let control = {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Ok(stream) = UnixStream::connect(&control_path) {
                break stream;
            }
            assert!(Instant::now() < deadline, "control socket never appeared");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    control.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    let mut reader = BufReader::new(control.try_clone().expect("clone"));
    let mut writer = control;
    writer.set_read_timeout(Some(TIMEOUT)).expect("timeout");

    let ready = read_control_line(&mut reader);
    assert_eq!(ready["msg"], "ready");
    let dns: SocketAddr = ready["dns"]
        .as_str()
        .expect("dns addr")
        .parse()
        .expect("parse");

    // Push a default-deny policy allowing one name. Queries come from
    // loopback, so the policy key is 127.0.0.1.
    send_op(
        &mut writer,
        &serde_json::json!({
            "op": "set_policy",
            "workspace_ip": "127.0.0.1",
            "generation": 1,
            "bundle": {
                "layers": {
                    "workspace": {
                        "default": "deny",
                        "rules": [
                            {"id": "npm", "action": "allow", "domains": ["example.com"]}
                        ]
                    }
                },
                "mode": "enforce",
                "enforcement": "ip"
            },
            "admin": {"allow_suffix_wildcards": false},
            "ipv6_egress": false,
            "host_local_allowed": false
        }),
    );
    // The push races the first query on another thread; probe until the
    // deny lands, draining the records each probe emits.
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let probe = ask(dns, 0x0001, b"\x04evil\x07example\x03com\x00");
        let installed = probe[3] & 0x0f == 3;
        let record = read_control_line(&mut reader);
        assert_eq!(record["msg"], "record");
        if installed {
            assert_eq!(record["verdict"], "deny");
            break;
        }
        assert!(Instant::now() < deadline, "pushed policy never took effect");
    }

    // Allowed name: insertion request first, then the relayed answer.
    let udp = UdpSocket::bind("127.0.0.1:0").expect("client udp");
    udp.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    udp.send_to(&query_packet(0x1001, b"\x07example\x03com\x00", 1), dns)
        .expect("send");
    let insert = read_control_line(&mut reader);
    assert_eq!(insert["msg"], "insert_addrs");
    assert_eq!(insert["workspace_ip"], "127.0.0.1");
    assert_eq!(insert["generation"], 1);
    assert_eq!(insert["name"], "example.com");
    assert_eq!(insert["rule"], "npm");
    assert_eq!(insert["addrs"], serde_json::json!(["93.184.216.34"]));
    assert_eq!(insert["ttl_secs"], 70);
    send_op(
        &mut writer,
        &serde_json::json!({"op": "insert_result", "id": insert["id"], "admitted": true}),
    );
    let mut buffer = vec![0u8; 4096];
    let (length, _) = udp.recv_from(&mut buffer).expect("recv relay");
    assert_eq!(&buffer[0..2], &[0x10, 0x01]);
    assert_eq!(buffer[3] & 0x0f, 0);
    assert!(buffer[..length].ends_with(&[93, 184, 216, 34]));
    let record = read_control_line(&mut reader);
    assert_eq!(record["msg"], "record");
    assert_eq!(record["verdict"], "allow");
    assert_eq!(record["rule_id"], "npm");
    assert_eq!(record["policy_generation"], 1);

    // Denied name: NXDOMAIN with no insertion and no upstreaming.
    let denied = ask(dns, 0x1002, b"\x04evil\x07example\x03com\x00");
    assert_eq!(denied[3] & 0x0f, 3);
    let record = read_control_line(&mut reader);
    assert_eq!(record["msg"], "record");
    assert_eq!(record["verdict"], "deny");
    writer.set_read_timeout(Some(QUIET)).expect("quiet timeout");
    let mut quiet = BufReader::new(writer.try_clone().expect("clone"));
    let mut line = String::new();
    assert!(
        quiet.read_line(&mut line).is_err(),
        "denied names must not insert: {line}"
    );
    writer.set_read_timeout(Some(TIMEOUT)).expect("timeout");

    // Refused insertion: the allowed name fails closed with SERVFAIL.
    // Generation 2 allows a second name the first generation denied, so
    // probing it both detects the swap and triggers the refusal without
    // touching the cached allow from the first exchange.
    send_op(
        &mut writer,
        &serde_json::json!({
            "op": "set_policy",
            "workspace_ip": "127.0.0.1",
            "generation": 2,
            "bundle": {
                "layers": {
                    "workspace": {
                        "default": "deny",
                        "rules": [
                            {"id": "npm", "action": "allow", "domains": ["example.com", "example.net"]}
                        ]
                    }
                },
                "mode": "enforce",
                "enforcement": "ip"
            },
            "admin": {"allow_suffix_wildcards": false},
            "ipv6_egress": false,
            "host_local_allowed": false
        }),
    );
    let deadline = Instant::now() + TIMEOUT;
    loop {
        udp.send_to(&query_packet(0x1003, b"\x07example\x03net\x00", 1), dns)
            .expect("send");
        let line = read_control_line(&mut reader);
        if line["msg"] == "insert_addrs" {
            assert_eq!(line["generation"], 2);
            send_op(
                &mut writer,
                &serde_json::json!({"op": "insert_result", "id": line["id"], "admitted": false, "reason": "test refuses"}),
            );
            let (_, _) = udp.recv_from(&mut buffer).expect("recv servfail");
            assert_eq!(buffer[3] & 0x0f, 2);
            let record = read_control_line(&mut reader);
            assert_eq!(record["verdict"], "deny");
            assert_eq!(record["reason"], "capacity");
            break;
        }
        assert_eq!(line["msg"], "record");
        assert_eq!(line["verdict"], "deny");
        let mut buffer = vec![0u8; 4096];
        let _ = udp.recv_from(&mut buffer).expect("recv nxdomain");
        assert_eq!(buffer[3] & 0x0f, 3);
        assert!(Instant::now() < deadline, "generation 2 never took effect");
    }

    // Graceful shutdown with stats.
    send_op(&mut writer, &serde_json::json!({"op": "shutdown"}));
    let stats = read_control_line(&mut reader);
    assert_eq!(stats["msg"], "stats");
    assert!(stats["denied_policy"].as_u64().unwrap_or(0) >= 2);

    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = netd.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "netd did not exit after shutdown"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success());
    running.store(false, std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}
