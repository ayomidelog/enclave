//! The plugin management command family against a live daemon.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use base64::Engine;
use enclave_client::Client;
use enclave_protocol::ErrorCode;
use flate2::write::GzEncoder;
use flate2::Compression;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use tar::Builder;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn plugin_install_enable_disable_logs_and_permissions_work() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-commands");
    let socket_dir = state_dir("enclave-int-plugin-commands-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let source = state.join("source-deny");
    fs::create_dir_all(&source).expect("source");
    let script = source.join("check.sh");
    fs::write(
        &script,
        "#!/bin/sh\necho plugin-stderr-marker >&2\nread line\nprintf '%s\\n' '{\"result\":{\"decision\":\"deny\",\"message\":\"denied by installed plugin\"}}'\n",
    )
    .expect("script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        source.join("plugin.toml"),
        "[plugin]\nname = \"installed-deny\"\nversion = \"1.0.0\"\nkind = \"policy\"\ncommand = \"check.sh\"\ntimeout_secs = 5\n",
    )
    .expect("manifest");

    let keypair = Ed25519KeyPair::from_seed_unchecked(&[31_u8; 32]).expect("key");
    let signature = keypair.sign(&enclave::plugin::artifact_digest(&source).expect("digest"));
    fs::write(
        source.join("plugin.sig"),
        base64::engine::general_purpose::STANDARD.encode(signature.as_ref()),
    )
    .expect("signature");
    let keys = state.join("plugin-keys");
    fs::create_dir_all(&keys).expect("keys");
    fs::write(
        keys.join("test.pub"),
        base64::engine::general_purpose::STANDARD.encode(keypair.public_key().as_ref()),
    )
    .expect("key");

    let archive = state.join("source-deny.tar.gz");
    let file = fs::File::create(&archive).expect("archive");
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);
    builder
        .append_dir_all("source-deny", &source)
        .expect("append plugin source");
    builder.finish().expect("finish archive");
    let encoder = builder.into_inner().expect("archive encoder");
    encoder.finish().expect("finish gzip");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);

    let output = daemon.cli(&["plugin", "install", archive.to_str().expect("archive path")]);
    assert!(
        output.status.success(),
        "install failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let output = daemon.cli(&["plugin", "list"]);
    assert!(output.status.success(), "{output:?}");
    let listed = String::from_utf8_lossy(&output.stdout);
    assert!(listed.contains("installed-deny"), "{listed}");
    assert!(listed.contains("enabled"), "{listed}");
    assert!(listed.contains("signed=true"), "{listed}");

    let output = daemon.cli(&["plugin", "permissions", "installed-deny"]);
    assert!(output.status.success(), "{output:?}");
    let permissions = String::from_utf8_lossy(&output.stdout);
    assert!(permissions.contains("network=false"), "{permissions}");
    assert!(permissions.contains("read paths"), "{permissions}");

    client
        .put(
            "/v1/sandboxes/commands",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let denied = client
        .put(
            "/v1/sandboxes/commands/workspaces/blocked",
            Some(&json!({"start": true})),
        )
        .expect_err("enabled plugin must deny");
    assert_eq!(denied.code(), Some(ErrorCode::PolicyDenied), "{denied}");

    let output = daemon.cli(&["plugin", "disable", "installed-deny"]);
    assert!(output.status.success(), "{output:?}");
    let allowed = client
        .put(
            "/v1/sandboxes/commands/workspaces/allowed",
            Some(&json!({"start": true})),
        )
        .expect("disabled plugin must not run");
    assert_eq!(allowed["workspace"]["status"], "running");

    let output = daemon.cli(&["plugin", "enable", "installed-deny"]);
    assert!(output.status.success(), "{output:?}");
    let denied = client
        .put(
            "/v1/sandboxes/commands/workspaces/blocked-again",
            Some(&json!({"start": true})),
        )
        .expect_err("re-enabled plugin must deny");
    assert_eq!(denied.code(), Some(ErrorCode::PolicyDenied), "{denied}");

    let output = daemon.cli(&["plugin", "logs", "installed-deny"]);
    assert!(output.status.success(), "{output:?}");
    let logs = String::from_utf8_lossy(&output.stdout);
    assert!(logs.contains("plugin-stderr-marker"), "{logs}");
    assert!(logs.contains("installed"), "{logs}");

    let installed_script = state.join("plugins/installed-deny/check.sh");
    let mut tampered = fs::read(&installed_script).expect("installed script");
    tampered.push(b'\n');
    fs::write(&installed_script, tampered).expect("tamper");
    let output = daemon.cli(&["plugin", "list"]);
    assert!(
        !output.status.success(),
        "tampered artifact must fail discovery: {output:?}"
    );

    let output = daemon.cli(&["plugin", "install", source.to_str().expect("source path")]);
    assert!(output.status.success(), "reinstall failed: {output:?}");
    let output = daemon.cli(&["plugin", "list"]);
    assert!(output.status.success(), "{output:?}");

    let output = daemon.cli(&["plugin", "key", "list"]);
    assert!(output.status.success(), "{output:?}");
    let keys = String::from_utf8_lossy(&output.stdout);
    assert!(keys.contains("test"), "{keys}");
    assert!(keys.contains("state"), "{keys}");

    let output = daemon.cli(&["plugin", "key", "remove", "test"]);
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("removed test"),
        "{output:?}"
    );
    let output = daemon.cli(&["plugin", "key", "list"]);
    assert!(output.status.success(), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("test"));

    let output = daemon.cli(&["plugin", "list"]);
    assert!(
        !output.status.success(),
        "a revoked trust key must leave signed plugins untrusted: {output:?}"
    );

    client
        .delete("/v1/sandboxes/commands")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}
