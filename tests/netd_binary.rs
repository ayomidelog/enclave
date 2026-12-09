//! End-to-end: the real `enclave-netd` binary against a fake upstream.
//!
//! Unprivileged (loopback, ephemeral ports) so it runs in any CI. Exercises
//! the full loop: spawn → Ready → UDP + TCP relay → record → Shutdown →
//! Stats → exit 0.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(10);

fn query_packet(id: u16, qtype: u16) -> Vec<u8> {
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
    packet.extend_from_slice(b"\x07example\x03com\x00");
    packet.extend_from_slice(&[(qtype >> 8) as u8, qtype as u8, 0x00, 0x01]);
    packet
}

fn answer_for(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 0x01;
    response.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34,
    ]);
    response
}

/// Fake upstream serving UDP and TCP on the same port until the flag drops.
fn fake_upstream(running: std::sync::Arc<std::sync::atomic::AtomicBool>) -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind fake udp");
    let addr = udp.local_addr().expect("fake addr");
    let tcp = TcpListener::bind(addr).expect("bind fake tcp");
    udp.set_read_timeout(Some(Duration::from_millis(100)))
        .expect("timeout");
    tcp.set_nonblocking(true).expect("nonblocking");
    let flag = running.clone();
    std::thread::spawn(move || {
        let mut buffer = vec![0u8; 4096];
        while flag.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((length, peer)) = udp.recv_from(&mut buffer) {
                let _ = udp.send_to(&answer_for(&buffer[..length]), peer);
            }
            if let Ok((mut stream, _)) = tcp.accept() {
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let length = u16::from_be_bytes(length) as usize;
                let mut query = vec![0u8; length];
                if stream.read_exact(&mut query).is_err() {
                    continue;
                }
                let answer = answer_for(&query);
                let prefix = (answer.len() as u16).to_be_bytes();
                let _ = stream
                    .write_all(&prefix)
                    .and_then(|()| stream.write_all(&answer));
            }
        }
    });
    addr
}

fn read_control_line(reader: &mut std::io::BufReader<UnixStream>) -> Value {
    use std::io::BufRead;
    let mut line = String::new();
    reader.read_line(&mut line).expect("control line");
    serde_json::from_str(&line).expect("control json")
}

#[test]
fn binary_relays_udp_and_tcp_and_reports_records() {
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let upstream = fake_upstream(running.clone());
    let dir = std::env::temp_dir().join(format!("enclave-netd-binary-{}", std::process::id()));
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
        let deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            if let Ok(stream) = UnixStream::connect(&control_path) {
                break stream;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "control socket never appeared"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    control.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    let mut reader = std::io::BufReader::new(control.try_clone().expect("clone"));
    let ready = read_control_line(&mut reader);
    assert_eq!(ready["msg"], "ready");
    let dns: SocketAddr = ready["dns"]
        .as_str()
        .expect("dns addr")
        .parse()
        .expect("parse dns");
    assert_ne!(dns.port(), 0);

    // UDP relay.
    let udp = UdpSocket::bind("127.0.0.1:0").expect("client udp");
    udp.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    let query = query_packet(0x1111, 1);
    udp.send_to(&query, dns).expect("send udp");
    let mut buffer = vec![0u8; 4096];
    let (length, _) = udp.recv_from(&mut buffer).expect("recv udp");
    assert_eq!(&buffer[0..2], &[0x11, 0x11]);
    assert_eq!(buffer[3] & 0x0f, 0);
    assert!(buffer[..length].ends_with(&[93, 184, 216, 34]));

    let record = read_control_line(&mut reader);
    assert_eq!(record["msg"], "record");
    assert_eq!(record["name"], "example.com");
    assert_eq!(record["qtype"], 1);
    assert_eq!(record["protocol"], "udp");
    assert_eq!(record["answers"], serde_json::json!(["93.184.216.34"]));
    assert_eq!(record["verdict"], "allow");
    assert_eq!(record["mode"], "monitor");

    // TCP relay (length-prefixed).
    let mut tcp = TcpStream::connect_timeout(&dns, TIMEOUT).expect("connect tcp");
    tcp.set_read_timeout(Some(TIMEOUT)).expect("timeout");
    let query = query_packet(0x2222, 1);
    tcp.write_all(&(query.len() as u16).to_be_bytes())
        .expect("tcp len");
    tcp.write_all(&query).expect("tcp query");
    let mut length = [0u8; 2];
    tcp.read_exact(&mut length).expect("tcp resp len");
    let length = u16::from_be_bytes(length) as usize;
    let mut answer = vec![0u8; length];
    tcp.read_exact(&mut answer).expect("tcp resp");
    assert_eq!(&answer[0..2], &[0x22, 0x22]);
    assert!(answer.ends_with(&[93, 184, 216, 34]));
    let record = read_control_line(&mut reader);
    assert_eq!(record["protocol"], "tcp");

    // Malformed packets get no answer (and no record).
    udp.send_to(&[0x00, 0x01, 0x02], dns).expect("send junk");
    udp.set_read_timeout(Some(Duration::from_millis(300)))
        .expect("timeout");
    assert!(udp.recv_from(&mut buffer).is_err(), "junk must be dropped");

    // Graceful shutdown with stats.
    let mut writer = control;
    writer
        .write_all(b"{\"op\":\"shutdown\"}\n")
        .expect("shutdown op");
    let stats = read_control_line(&mut reader);
    assert_eq!(stats["msg"], "stats");
    assert_eq!(stats["queries"], 3);
    assert_eq!(stats["forwarded"], 2);
    assert_eq!(stats["dropped_malformed"], 1);

    let deadline = std::time::Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = netd.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "netd did not exit after shutdown"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success());
    running.store(false, std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}
