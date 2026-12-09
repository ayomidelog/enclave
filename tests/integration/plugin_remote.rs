//! Installing a plugin archive from a pinned remote URL.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;

use enclave_client::Client;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::support::{root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn remote_plugin_install_verifies_the_pinned_digest() {
    if !root_only() {
        return;
    }
    let root = std::env::temp_dir().join(format!(
        "enclave-int-plugin-remote-{}",
        uuid::Uuid::new_v4()
    ));
    let source = root.join("source");
    fs::create_dir_all(&source).expect("source dir");
    let script = source.join("check.sh");
    fs::write(
        &script,
        "#!/bin/sh\nread line\nprintf '%s\\n' '{\"result\":{\"decision\":\"allow\"}}'\n",
    )
    .expect("script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        source.join("plugin.toml"),
        "[plugin]\nname = \"remote-policy\"\nversion = \"1.2.3\"\nkind = \"policy\"\ncommand = \"check.sh\"\ntimeout_secs = 5\n",
    )
    .expect("manifest");
    let archive_path = root.join("remote-policy.tar.gz");
    let file = fs::File::create(&archive_path).expect("archive");
    let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    builder
        .append_dir_all("remote-policy", &source)
        .expect("append source tree");
    let encoder = builder.into_inner().expect("finish tar");
    encoder.finish().expect("finish gzip");
    let archive = fs::read(&archive_path).expect("read archive");
    let digest = format!("{:x}", Sha256::digest(&archive));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    let served = archive.clone();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request);
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/gzip\r\nConnection: close\r\n\r\n",
                served.len()
            );
            stream.write_all(header.as_bytes()).expect("header");
            stream.write_all(&served).expect("body");
        }
    });

    let state = state_dir("enclave-int-plugin-remote");
    let socket_dir = state_dir("enclave-int-plugin-remote-socket");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    let installed = client
        .post(
            "/v1/plugins/install",
            Some(&json!({
                "source": format!("http://{address}/remote-policy.tar.gz#sha256={digest}")
            })),
        )
        .expect("remote install");
    assert_eq!(installed["name"], "remote-policy");
    assert_eq!(installed["version"], "1.2.3");
    assert!(client
        .get("/v1/plugins")
        .expect("list")
        .as_array()
        .expect("plugins")
        .iter()
        .any(|plugin| plugin["name"] == "remote-policy"));

    let rejected = client
        .post(
            "/v1/plugins/install",
            Some(&json!({
                "source": format!("http://{address}/remote-policy.tar.gz#sha256={}", "0".repeat(64))
            })),
        )
        .expect_err("wrong digest must fail");
    assert!(rejected.to_string().contains("SHA-256"), "{rejected}");

    server.join().expect("server");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
    let _ = fs::remove_dir_all(root);
}
