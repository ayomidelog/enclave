//! Snapshot archive download with offset resume and chunked upload.
//!
//! The archive must survive the round trip byte-for-byte: download it, resume
//! from the middle, re-upload it in chunks under a new name, and restore from
//! the re-imported copy.

use enclave_client::{Client, SnapshotUploadTarget};
use enclave_protocol::frame::FrameType;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn snapshot_archive_streams_down_and_chunks_back_up() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-snapshot-streaming");
    let socket_dir = state_dir("enclave-int-snapshot-streaming-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/snapmove",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/snapmove/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    client
        .write_file("snapmove", "app", "/home/cargo.txt", b"stream me\n", true)
        .expect("seed file");
    client
        .post(
            "/v1/sandboxes/snapmove/workspaces/app/snapshots",
            Some(&json!({ "name": "snap1" })),
        )
        .expect("create snapshot");

    let (meta, full) = download(&client, 0);
    assert!(!full.is_empty(), "archive download was empty");
    assert_eq!(
        meta["size"].as_u64().expect("meta size"),
        full.len() as u64,
        "meta size must match downloaded bytes"
    );
    assert_eq!(meta["offset"].as_u64(), Some(0));

    let halfway = full.len() / 2;
    let (resume_meta, resumed) = download(&client, halfway as u64);
    assert_eq!(resume_meta["offset"].as_u64(), Some(halfway as u64));
    assert_eq!(
        resumed,
        full[halfway..],
        "resumed download must match the archive tail"
    );

    let over = client.stream_snapshot_archive("snapmove", "app", "snap1", full.len() as u64 + 1);
    assert!(over.is_err(), "offset beyond size must fail");

    client
        .delete("/v1/sandboxes/snapmove/workspaces/app/snapshots/snap1")
        .expect("delete snapshot");

    let session = "stream-roundtrip";
    let third = full.len() / 3;
    let parts = [&full[..third], &full[third..2 * third], &full[2 * third..]];
    let mut offset = 0u64;
    for (index, part) in parts.iter().enumerate() {
        let last = index == parts.len() - 1;
        let target = SnapshotUploadTarget {
            sandbox: "snapmove",
            workspace: "app",
            session,
            offset,
            final_chunk: last,
            name: last.then_some("snap2"),
            replace: false,
        };
        let response = client
            .upload_snapshot_chunk(&target, part)
            .expect("upload chunk");
        offset += part.len() as u64;
        assert_eq!(
            response["received"].as_u64(),
            Some(offset),
            "server must acknowledge cumulative bytes"
        );
        if last {
            assert_eq!(response["complete"], true);
            assert_eq!(response["snapshot"]["name"], "snap2");
        }
    }

    let wrong = SnapshotUploadTarget {
        sandbox: "snapmove",
        workspace: "app",
        session: "stream-roundtrip-bad",
        offset: 7,
        final_chunk: false,
        name: None,
        replace: false,
    };
    let bad = client.upload_snapshot_chunk(&wrong, b"junk");
    assert!(bad.is_err(), "wrong-offset chunk must fail");

    let snapshots = client
        .get("/v1/sandboxes/snapmove/workspaces/app/snapshots")
        .expect("list snapshots");
    assert!(
        snapshots
            .as_array()
            .is_some_and(|list| list.iter().any(|entry| entry["name"] == "snap2")),
        "re-imported snapshot must be listed: {snapshots}"
    );
    client
        .post(
            "/v1/sandboxes/snapmove/workspaces/app/snapshots/snap2/restore",
            Some(&json!({ "snapshot": "snap2" })),
        )
        .expect("restore re-imported snapshot");
    let restored = client
        .get_bytes("/v1/sandboxes/snapmove/workspaces/app/files?path=/home/cargo.txt")
        .expect("read restored file");
    assert_eq!(restored, b"stream me\n");

    client
        .delete("/v1/sandboxes/snapmove")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn download(client: &Client, offset: u64) -> (serde_json::Value, Vec<u8>) {
    let mut stream = client
        .stream_snapshot_archive("snapmove", "app", "snap1", offset)
        .expect("open archive stream");
    let mut meta = serde_json::Value::Null;
    let mut bytes = Vec::new();
    loop {
        let frame = stream
            .read_frame()
            .expect("archive frame")
            .expect("archive stream ended early");
        match frame.frame_type {
            FrameType::Meta => {
                meta = serde_json::from_slice(&frame.payload).expect("meta json");
            }
            FrameType::Stdout => bytes.extend_from_slice(&frame.payload),
            FrameType::Exit => break,
            FrameType::Error => panic!(
                "archive stream error: {}",
                String::from_utf8_lossy(&frame.payload)
            ),
            _ => {}
        }
    }
    (meta, bytes)
}
