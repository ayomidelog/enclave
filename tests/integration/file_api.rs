//! Complete file API: stat, mkdir, remove, rename, copy, checksum,
//! ranged reads, and framed streaming upload.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use enclave_client::Client;
use enclave_protocol::frame::{Frame, FrameType};
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn file_stat_mkdir_remove_rename_copy_checksum_and_ranges() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-file-api");
    let socket_dir = state_dir("enclave-int-file-api-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/fileapi",
            Some(&json!({ "bootstrap_method": "cached_rootfs", "suite": "bookworm" })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/fileapi/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    let ws = "/v1/sandboxes/fileapi/workspaces/app";

    // mkdir (nested with parents) + stat of the leaf.
    let created = client
        .post(
            &format!("{ws}/files/mkdir?path=/home/sub/dir&parents=true"),
            Some(&json!({})),
        )
        .expect("mkdir parents");
    assert_eq!(created["path"], "/home/sub/dir");
    let stat = client
        .get(&format!("{ws}/files/stat?path=/home/sub/dir"))
        .expect("stat dir");
    assert_eq!(stat["kind"], "directory");

    // write + checksum + stat size.
    client
        .write_file("fileapi", "app", "/home/sub/data.txt", b"hello world", true)
        .expect("write file");
    let sum = client
        .get(&format!("{ws}/files/checksum?path=/home/sub/data.txt"))
        .expect("checksum");
    assert_eq!(sum["hex"], sha256_hex(b"hello world"));
    assert_eq!(sum["size"], 11);

    // ranged read returns exactly the slice.
    let range = client
        .get_bytes(&format!(
            "{ws}/files?path=/home/sub/data.txt&offset=6&length=5"
        ))
        .expect("ranged read");
    assert_eq!(range, b"world");

    // copy inside the workspace, then rename it.
    let copied = client
        .post(
            &format!("{ws}/files/copy"),
            Some(&json!({ "from": "/home/sub/data.txt", "to": "/home/sub/copy.txt" })),
        )
        .expect("copy file");
    assert_eq!(copied["bytes_copied"], 11);
    client
        .post(
            &format!("{ws}/files/rename"),
            Some(&json!({ "from": "/home/sub/copy.txt", "to": "/home/sub/moved.txt" })),
        )
        .expect("rename file");
    let moved = client
        .get_bytes(&format!("{ws}/files?path=/home/sub/moved.txt"))
        .expect("read moved");
    assert_eq!(moved, b"hello world");

    // rename onto an existing path without overwrite is refused.
    let refused = client.post(
        &format!("{ws}/files/rename"),
        Some(&json!({ "from": "/home/sub/moved.txt", "to": "/home/sub/data.txt" })),
    );
    assert!(
        refused.is_err(),
        "rename over existing must fail: {refused:?}"
    );

    // remove: bare directory refused, recursive removes the tree.
    let refused = client.delete(&format!("{ws}/files?path=/home/sub"));
    assert!(
        refused.is_err(),
        "bare directory remove must fail: {refused:?}"
    );
    client
        .delete(&format!("{ws}/files?path=/home/sub&recursive=true"))
        .expect("recursive remove");
    let gone = client.get(&format!("{ws}/files/stat?path=/home/sub/data.txt"));
    assert!(gone.is_err(), "removed file must not stat: {gone:?}");
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn framed_upload_publishes_atomically_and_verifies_size() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-file-upload");
    let socket_dir = state_dir("enclave-int-file-upload-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/upload",
            Some(&json!({ "bootstrap_method": "cached_rootfs", "suite": "bookworm" })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/upload/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    let mut stream = UnixStream::connect(socket_dir.join("manager.sock")).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    write!(
        stream,
        "POST /v1/sandboxes/upload/workspaces/app/files/stream HTTP/1.1\r\n\
         Host: enclave\r\nEnclave-Protocol: 1\r\nContent-Length: 0\r\n\
         Upgrade: enclave-stream/1\r\nConnection: Upgrade\r\n\r\n"
    )
    .expect("write upgrade request");
    // Read the 101 response headers.
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("read headers");
        raw.push(byte[0]);
    }
    let headers = String::from_utf8_lossy(&raw);
    assert!(headers.contains("101"), "expected upgrade: {headers}");

    let payload: &[u8] = b"streamed-bytes";
    Frame::new(
        FrameType::Meta,
        serde_json::to_vec(&json!({
            "path": "/home/up.txt",
            "overwrite": true,
            "size": payload.len(),
        }))
        .expect("meta json"),
    )
    .encode(&mut stream)
    .expect("send meta");
    Frame::new(FrameType::Stdin, payload.to_vec())
        .encode(&mut stream)
        .expect("send data");
    Frame::new(
        FrameType::Exit,
        serde_json::to_vec(&json!({ "exit_code": 0 })).expect("exit json"),
    )
    .encode(&mut stream)
    .expect("send exit");

    let reply = Frame::decode(&mut stream)
        .expect("decode reply")
        .expect("reply frame");
    assert_eq!(reply.frame_type, FrameType::Meta);
    let summary: serde_json::Value = serde_json::from_slice(&reply.payload).expect("summary json");
    assert_eq!(summary["bytes_written"], payload.len());
    assert_eq!(summary["sha256"], sha256_hex(payload));
    drop(stream);

    let stored = client
        .get_bytes("/v1/sandboxes/upload/workspaces/app/files?path=/home/up.txt")
        .expect("read uploaded file");
    assert_eq!(stored, payload);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn framed_archive_upload_extracts_into_directory() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-file-archive-upload");
    let socket_dir = state_dir("enclave-int-file-archive-upload-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/upload",
            Some(&json!({ "bootstrap_method": "cached_rootfs", "suite": "bookworm" })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/upload/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    // Build a small tar.gz payload with the host tar the suite already requires.
    let src = state_dir("enclave-int-file-archive-src");
    std::fs::create_dir_all(src.join("sub")).expect("src subdir");
    std::fs::write(src.join("hello.txt"), b"hello-archive").expect("src file");
    std::fs::write(src.join("sub/nested.txt"), b"nested-bytes").expect("nested file");
    let archive_path = src.with_extension("tar.gz");
    let tar_status = std::process::Command::new("tar")
        .args([
            "-czf",
            archive_path.to_str().expect("path"),
            "-C",
            src.to_str().expect("src"),
            ".",
        ])
        .status()
        .expect("run tar");
    assert!(tar_status.success(), "tar -czf failed");
    let payload = std::fs::read(&archive_path).expect("read archive");

    let mut stream = UnixStream::connect(socket_dir.join("manager.sock")).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    write!(
        stream,
        "POST /v1/sandboxes/upload/workspaces/app/files/stream HTTP/1.1\r\n\
         Host: enclave\r\nEnclave-Protocol: 1\r\nContent-Length: 0\r\n\
         Upgrade: enclave-stream/1\r\nConnection: Upgrade\r\n\r\n"
    )
    .expect("write upgrade request");
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("read headers");
        raw.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&raw).contains("101"),
        "expected upgrade"
    );

    Frame::new(
        FrameType::Meta,
        serde_json::to_vec(&json!({
            "path": "/home/imported",
            "archive": true,
            "size": payload.len(),
        }))
        .expect("meta json"),
    )
    .encode(&mut stream)
    .expect("send meta");
    Frame::new(FrameType::Stdin, payload.clone())
        .encode(&mut stream)
        .expect("send data");
    Frame::new(
        FrameType::Exit,
        serde_json::to_vec(&json!({ "exit_code": 0 })).expect("exit json"),
    )
    .encode(&mut stream)
    .expect("send exit");

    let reply = Frame::decode(&mut stream)
        .expect("decode reply")
        .expect("reply frame");
    assert_eq!(reply.frame_type, FrameType::Meta);
    let summary: serde_json::Value = serde_json::from_slice(&reply.payload).expect("summary json");
    assert_eq!(summary["bytes_written"], payload.len());
    assert!(
        summary["extracted_entries"].as_u64().expect("entries") >= 2,
        "summary: {summary}"
    );
    drop(stream);

    let hello = client
        .get_bytes("/v1/sandboxes/upload/workspaces/app/files?path=/home/imported/hello.txt")
        .expect("read extracted file");
    assert_eq!(hello, b"hello-archive");
    let nested = client
        .get_bytes("/v1/sandboxes/upload/workspaces/app/files?path=/home/imported/sub/nested.txt")
        .expect("read nested extracted file");
    assert_eq!(nested, b"nested-bytes");
}
