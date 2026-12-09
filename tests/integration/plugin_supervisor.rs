//! Long-lived plugin supervision, filesystem permissions, and signed artifacts.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine;
use enclave_client::Client;
use enclave_protocol::ErrorCode;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn long_lived_plugins_are_signed_sandboxed_and_supervised() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-supervisor");
    let socket_dir = state_dir("enclave-int-plugin-supervisor-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/supervisor");
    let granted_dir = state.join("granted");
    let output_dir = state.join("plugin-output");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    fs::create_dir_all(&granted_dir).expect("granted dir");
    fs::create_dir_all(&output_dir).expect("output dir");
    fs::write(granted_dir.join("token"), "granted").expect("granted token");
    fs::write(state.join("secret"), "secret").expect("denied secret");
    let data_dir = state.join("plugin-data/supervisor");

    let script_path = plugin_dir.join("supervisor.py");
    let script = r#"import json
import os
import sys

data, denied, granted, output = sys.argv[1:5]
with open(os.path.join(data, "starts"), "a", encoding="utf-8") as starts:
    starts.write(f"{os.getpid()}\n")
with open(os.path.join(data, "pid"), "w", encoding="utf-8") as pid_file:
    pid_file.write(str(os.getpid()))

def readable(path):
    try:
        with open(path, "rb") as source:
            source.read(1)
        return True
    except OSError:
        return False

for line in sys.stdin:
    if not line.strip():
        continue
    request = json.loads(line)
    if request.get("method") == "plugin.hello":
        result = {"protocol": 1}
    elif request.get("params", {}).get("workspace", {}).get("name") == "no-decision":
        result = {}
    elif readable(denied):
        result = {"decision": "deny", "message": "denied path was readable"}
    elif not readable(os.path.join(granted, "token")):
        result = {"decision": "deny", "message": "granted path was blocked"}
    else:
        try:
            with open(os.path.join(output, "seen"), "a", encoding="utf-8") as seen:
                seen.write("ok\n")
        except OSError:
            result = {"decision": "deny", "message": "write path was blocked"}
        else:
            result = {"decision": "allow"}
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
"#;
    fs::write(&script_path, script).expect("plugin script");
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"supervisor\"\nversion = \"0.1.0\"\nkind = \"policy\"\nmode = \"long_lived\"\ncommand = \"/usr/bin/python3\"\nargs = [\"-B\", \"{}\", \"{}\", \"{}\", \"{}\", \"{}\"]\ntimeout_secs = 5\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 64\nfilesystem_read = [\"{}\"]\nfilesystem_write = [\"{}\"]\n",
            script_path.display(),
            data_dir.display(),
            state.join("secret").display(),
            granted_dir.display(),
            output_dir.display(),
            granted_dir.display(),
            output_dir.display()
        ),
    )
    .expect("plugin manifest");

    let keypair = Ed25519KeyPair::from_seed_unchecked(&[11_u8; 32]).expect("keypair");
    let signature =
        keypair.sign(&enclave::plugin::artifact_digest(&plugin_dir).expect("artifact digest"));
    fs::write(
        plugin_dir.join("plugin.sig"),
        base64::engine::general_purpose::STANDARD.encode(signature.as_ref()),
    )
    .expect("signature");
    let keys = state.join("plugin-keys");
    fs::create_dir_all(&keys).expect("key dir");
    fs::write(
        keys.join("test.pub"),
        base64::engine::general_purpose::STANDARD.encode(keypair.public_key().as_ref()),
    )
    .expect("public key");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    let admin = client.with_project("default");

    let plugins = admin.get("/v1/plugins").expect("plugins");
    assert_eq!(plugins[0]["name"], "supervisor");
    assert_eq!(plugins[0]["mode"], "long_lived");
    assert_eq!(plugins[0]["signed"], true);
    assert_eq!(
        plugins[0]["permissions"]["filesystem_read"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    admin
        .put(
            "/v1/sandboxes/plugin-supervisor",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    admin
        .put(
            "/v1/sandboxes/plugin-supervisor/workspaces/one",
            Some(&json!({})),
        )
        .expect("first workspace start");
    admin
        .put(
            "/v1/sandboxes/plugin-supervisor/workspaces/two",
            Some(&json!({})),
        )
        .expect("second workspace start");

    let first_starts = starts(&data_dir);
    assert_eq!(first_starts.len(), 1, "{first_starts:?}");
    assert!(
        output_dir.join("seen").is_file(),
        "declared write path was not used"
    );
    let first_pid = plugin_pid(&data_dir);

    let tampered = format!("{script}\n# tampered\n");
    fs::write(&script_path, &tampered).expect("tamper");
    let denied = admin
        .put(
            "/v1/sandboxes/plugin-supervisor/workspaces/tampered",
            Some(&json!({})),
        )
        .expect_err("a tampered artifact must fail closed");
    assert_eq!(
        denied.code(),
        Some(ErrorCode::PluginUnavailable),
        "{denied}"
    );
    let plugins = admin
        .get("/v1/plugins")
        .expect_err("tampered plugin discovery");
    assert_eq!(
        plugins.code(),
        Some(ErrorCode::PluginUnavailable),
        "{plugins}"
    );
    fs::write(&script_path, script).expect("restore");

    unsafe {
        libc::kill(first_pid as i32, libc::SIGKILL);
    }
    let unavailable = admin
        .put(
            "/v1/sandboxes/plugin-supervisor/workspaces/killed",
            Some(&json!({})),
        )
        .expect_err("a killed plugin must fail closed");
    assert_eq!(
        unavailable.code(),
        Some(ErrorCode::PluginUnavailable),
        "{unavailable}"
    );
    wait_for_process_exit(first_pid);
    admin
        .get("/v1/health/live")
        .expect("daemon survives plugin death");

    std::thread::sleep(Duration::from_millis(500));
    admin
        .put(
            "/v1/sandboxes/plugin-supervisor/workspaces/restarted",
            Some(&json!({})),
        )
        .expect("the plugin restarts after its backoff");
    let restarted_starts = starts(&data_dir);
    assert_eq!(restarted_starts.len(), 2, "{restarted_starts:?}");
    let restarted_pid = plugin_pid(&data_dir);
    assert_ne!(first_pid, restarted_pid);

    admin
        .delete("/v1/sandboxes/plugin-supervisor")
        .expect("destroy sandbox");
    let daemon_pid = daemon.pid();
    drop(daemon);
    wait_for_process_exit(daemon_pid);
    wait_for_process_exit(restarted_pid);
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

fn starts(data_dir: &Path) -> Vec<String> {
    fs::read_to_string(data_dir.join("starts"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

fn plugin_pid(data_dir: &Path) -> u32 {
    fs::read_to_string(data_dir.join("pid"))
        .expect("plugin pid")
        .trim()
        .parse()
        .expect("numeric pid")
}

fn wait_for_process_exit(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "plugin process {pid} survived"
    );
}
