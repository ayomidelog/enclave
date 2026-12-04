//! Clone lineage and fan-out rollback.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn clones_record_lineage_and_roll_back_partial_fan_out() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-clone-lineage");
    let socket_dir = state_dir("enclave-int-clone-lineage-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/clone",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/clone/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");
    client
        .write_file("clone", "app", "/home/marker", b"source", true)
        .expect("write marker");

    let cloned = client
        .post(
            "/v1/sandboxes/clone/workspaces/app/clone",
            Some(&json!({ "as": "copy1" })),
        )
        .expect("clone");
    assert_eq!(cloned["cloned"][0]["name"], "copy1");
    assert_eq!(
        client
            .read_file("clone", "copy1", "/home/marker")
            .expect("cloned marker"),
        b"source"
    );
    let metadata =
        enclave::workspace::workspace_metadata(&state, "clone", "copy1").expect("metadata");
    let lineage = metadata.cloned_from.expect("clone lineage");
    assert_eq!(lineage.sandbox_id, metadata.sandbox_id);
    assert!(lineage.snapshot.is_some());

    // A fan-out that hits an existing name rolls back the successful clones.
    client
        .put("/v1/sandboxes/clone/workspaces/app-2", Some(&json!({})))
        .expect("conflicting workspace");
    let failed = client
        .post(
            "/v1/sandboxes/clone/workspaces/app/clone",
            Some(&json!({ "as": "app", "count": 2 })),
        )
        .expect_err("fan-out conflict must fail");
    assert!(failed.to_string().contains("already exists"));
    assert!(
        client.get("/v1/sandboxes/clone/workspaces/app-1").is_err(),
        "partial clones must be rolled back"
    );

    client
        .delete("/v1/sandboxes/clone/workspaces/copy1")
        .expect("destroy clone");
    client
        .delete("/v1/sandboxes/clone/workspaces/app-2")
        .expect("destroy conflicting");
    client
        .delete("/v1/sandboxes/clone/workspaces/app")
        .expect("destroy source");
    client
        .delete("/v1/sandboxes/clone")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn quiesce_hooks_run_before_clone_and_snapshot_copies() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-clone-quiesce");
    let socket_dir = state_dir("enclave-int-clone-quiesce-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/quiesce",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/quiesce/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");
    client
        .put(
            "/v1/sandboxes/quiesce/workspaces/plain",
            Some(&json!({ "start": true })),
        )
        .expect("ensure hookless workspace");
    client
        .post(
            "/v1/sandboxes/quiesce/workspaces/app/exec",
            Some(&json!({
                "argv": [
                    "/bin/sh",
                    "-c",
                    "mkdir -p /home/.enclave && printf '#!/bin/sh\\nprintf quiesced > /home/quiesce-marker\\n' > /home/.enclave/quiesce && chmod +x /home/.enclave/quiesce"
                ],
                "cwd": "/home"
            })),
        )
        .expect("install quiesce hook");

    client
        .post(
            "/v1/sandboxes/quiesce/workspaces/app/clone",
            Some(&json!({ "as": "copy-q", "quiesce": true })),
        )
        .expect("clone with quiesce");
    assert_eq!(
        client
            .read_file("quiesce", "copy-q", "/home/quiesce-marker")
            .expect("quiesce marker"),
        b"quiesced"
    );
    client
        .post(
            "/v1/sandboxes/quiesce/workspaces/plain/clone",
            Some(&json!({ "as": "copy-plain", "quiesce": true })),
        )
        .expect_err("a missing hook must fail quiesced clone");
    client
        .post(
            "/v1/sandboxes/quiesce/workspaces/app/snapshots",
            Some(&json!({ "name": "q1", "quiesce": true })),
        )
        .expect("snapshot with quiesce");
    client
        .post(
            "/v1/sandboxes/quiesce/workspaces/plain/snapshots",
            Some(&json!({ "name": "q2", "quiesce": true })),
        )
        .expect_err("a missing hook must fail quiesced snapshot");

    client
        .delete("/v1/sandboxes/quiesce")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn clones_carry_ports_apply_limit_overrides_and_keep_partial_fan_out() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-clone-options");
    let socket_dir = state_dir("enclave-int-clone-options-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/clone2",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/clone2/workspaces/app",
            Some(&json!({ "start": true })),
        )
        .expect("ensure workspace");
    client
        .post(
            "/v1/sandboxes/clone2/workspaces/app/resize",
            Some(&json!({ "memory_mb": 256 })),
        )
        .expect("set source memory limit");
    let host_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
        listener.local_addr().expect("address").port()
    };
    client
        .post(
            "/v1/sandboxes/clone2/workspaces/app/ports",
            Some(&json!({ "spec": format!("127.0.0.1:{host_port}:8080/tcp") })),
        )
        .expect("publish port");

    client
        .post(
            "/v1/sandboxes/clone2/workspaces/app/clone",
            Some(&json!({
                "as": "limited",
                "limits": { "max_procs": 100 }
            })),
        )
        .expect("clone with limit override");
    let metadata =
        enclave::workspace::workspace_metadata(&state, "clone2", "limited").expect("metadata");
    assert_eq!(metadata.limits.memory_bytes, Some(256 * 1024 * 1024));
    assert_eq!(metadata.limits.max_processes, Some(100));
    assert_eq!(metadata.published_ports.len(), 1);
    assert_eq!(metadata.published_ports[0].host_port, host_port);
    let conflict = client
        .post(
            "/v1/sandboxes/clone2/workspaces/limited/start",
            Some(&json!({})),
        )
        .expect_err("starting alongside the source must report the port conflict");
    assert!(
        conflict.to_string().contains("already in use"),
        "{conflict}"
    );

    client
        .put("/v1/sandboxes/clone2/workspaces/base-2", Some(&json!({})))
        .expect("conflicting workspace");
    client
        .post(
            "/v1/sandboxes/clone2/workspaces/app/clone",
            Some(&json!({
                "as": "base",
                "count": 2,
                "keep_partial": true
            })),
        )
        .expect_err("fan-out conflict must fail");
    client
        .get("/v1/sandboxes/clone2/workspaces/base-1")
        .expect("keep-partial must keep the successful clone");

    client
        .delete("/v1/sandboxes/clone2")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn clone_is_byte_identical_and_diverges_independently() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-clone-identity");
    let socket_dir = state_dir("enclave-int-clone-identity-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);
    client
        .put(
            "/v1/sandboxes/identity",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put("/v1/sandboxes/identity/workspaces/app", Some(&json!({})))
        .expect("ensure workspace");

    // A small tree with nesting, empty files, and binary bytes.
    client
        .post(
            "/v1/sandboxes/identity/workspaces/app/exec",
            Some(&json!({ "argv": ["/bin/sh", "-c", "mkdir -p /home/nested"] })),
        )
        .expect("seed directory");
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("/home/top.txt", b"top-level".to_vec()),
        ("/home/empty.txt", Vec::new()),
        ("/home/nested/mid.txt", b"nested".to_vec()),
        ("/home/nested/blob.bin", (0..=255_u8).collect()),
    ];
    for (path, bytes) in &files {
        client
            .write_file("identity", "app", path, bytes, true)
            .expect("seed file");
    }
    let before = tree_hash(&client, "identity", "app", &files);

    client
        .post(
            "/v1/sandboxes/identity/workspaces/app/clone",
            Some(&json!({ "as": "copy" })),
        )
        .expect("clone");
    assert_eq!(
        tree_hash(&client, "identity", "copy", &files),
        before,
        "the clone must be byte-identical at the snapshot point"
    );

    // Divergence runs both ways from here.
    client
        .write_file("identity", "copy", "/home/top.txt", b"changed", true)
        .expect("mutate clone");
    client
        .write_file("identity", "app", "/home/added.txt", b"new", true)
        .expect("mutate source");
    assert_eq!(
        tree_hash(&client, "identity", "app", &files),
        before,
        "mutating the clone must not touch the source"
    );
    assert_eq!(
        client
            .read_file("identity", "copy", "/home/top.txt")
            .expect("cloned edit"),
        b"changed"
    );
    assert!(
        client
            .read_file("identity", "copy", "/home/added.txt")
            .is_err(),
        "source edits after the clone must not leak into it"
    );

    client
        .delete("/v1/sandboxes/identity")
        .expect("destroy sandbox");
    drop(daemon);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

/// Hash the seeded paths and their bytes back through the file API.
fn tree_hash(client: &Client, sandbox: &str, workspace: &str, files: &[(&str, Vec<u8>)]) -> String {
    use blake2::{Blake2b512, Digest};
    let mut hasher = Blake2b512::new();
    let mut paths: Vec<&str> = files.iter().map(|(path, _)| *path).collect();
    paths.sort_unstable();
    for path in paths {
        let bytes = client
            .read_file(sandbox, workspace, path)
            .expect("read hashed file");
        hasher.update(path.as_bytes());
        hasher.update([0]);
        hasher.update(&bytes);
        hasher.update([0]);
    }
    format!("{:x}", hasher.finalize())
}
