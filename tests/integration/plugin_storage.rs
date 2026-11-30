//! Storage-backend plugins for snapshots and templates.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn a_storage_plugin_receives_snapshots_and_templates_atomically() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-storage");
    let socket_dir = state_dir("enclave-int-plugin-storage-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/storage-live");
    let data_dir = state.join("plugin-data/storage-live");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("storage.py");
    fs::write(
        &script,
        r#"import json
import os
import shutil
import sys

data = sys.argv[1]
remote = os.path.join(data, "remote")

def path_for(store, key):
    return os.path.join(remote, store, *key.split("/"))

for line in sys.stdin:
    if not line.strip():
        continue
    request = json.loads(line)
    method = request.get("method")
    params = request.get("params", {})
    try:
        if method == "plugin.hello":
            result = {"protocol": 1}
        elif method == "storage.put":
            if "reject" in params["key"]:
                raise ValueError("rejected by test")
            destination = path_for(params["store"], params["key"])
            temporary = destination + ".tmp"
            shutil.rmtree(temporary, ignore_errors=True)
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            shutil.copytree(params["path"], temporary)
            shutil.rmtree(destination, ignore_errors=True)
            os.replace(temporary, destination)
            result = {}
        elif method == "storage.get":
            source = path_for(params["store"], params["key"])
            shutil.copytree(source, params["path"])
            result = {}
        elif method == "storage.delete":
            shutil.rmtree(path_for(params["store"], params["key"]), ignore_errors=True)
            result = {}
        else:
            raise ValueError(f"unknown method {method}")
    except Exception as error:
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "error": {"message": str(error)}}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
"#,
    )
    .expect("script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"storage-live\"\nversion = \"0.1.0\"\nkind = \"storage\"\nmode = \"long_lived\"\nstores = [\"snapshots\", \"templates\"]\ncommand = \"/usr/bin/python3\"\nargs = [\"-B\", \"{}\", \"{}\"]\ntimeout_secs = 10\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 256\n",
            script.display(),
            data_dir.display()
        ),
    )
    .expect("manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/storage",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/storage/workspaces/app",
            Some(&json!({
                "start": true,
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("ensure workspace");
    client
        .post(
            "/v1/sandboxes/storage/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "printf storage-data > /home/marker"],
                "cwd": "/home"
            })),
        )
        .expect("write marker");

    assert!(
        client
            .post(
                "/v1/sandboxes/storage/workspaces/app/snapshots",
                Some(&json!({ "name": "reject-me" })),
            )
            .is_err(),
        "a rejected storage put must fail snapshot creation"
    );
    assert!(!local_snapshot_exists(&state, "reject-me"));
    assert!(!remote_has(&state, "snapshots", "reject-me"));

    client
        .post(
            "/v1/sandboxes/storage/workspaces/app/snapshots",
            Some(&json!({ "name": "remote-snapshot" })),
        )
        .expect("snapshot");
    assert!(remote_has(&state, "snapshots", "snapshot.json"));

    remove_local_snapshot(&state, "remote-snapshot");
    client
        .post(
            "/v1/sandboxes/storage/workspaces/app/snapshots/remote-snapshot/restore",
            Some(&json!({ "snapshot": "remote-snapshot" })),
        )
        .expect("restore from storage plugin");
    assert_eq!(
        client
            .read_file("storage", "app", "/home/marker")
            .expect("restored marker"),
        b"storage-data"
    );

    client
        .post(
            "/v1/sandboxes/storage/workspaces/app/snapshots",
            Some(&json!({ "name": "delete-me" })),
        )
        .expect("snapshot for deletion");
    assert!(remote_has(&state, "snapshots", "delete-me"));
    client
        .delete("/v1/sandboxes/storage/workspaces/app/snapshots/delete-me")
        .expect("delete snapshot");
    assert!(!local_snapshot_exists(&state, "delete-me"));
    assert!(!remote_has(&state, "snapshots", "delete-me"));

    client
        .post(
            "/v1/templates",
            Some(&json!({
                "sandbox": "storage",
                "workspace": "app",
                "name": "storage-template",
                "version": "1"
            })),
        )
        .expect("build template");
    assert!(remote_has(&state, "templates", "manifest.json"));
    fs::remove_dir_all(state.join("templates/storage-template/1")).expect("remove local template");
    client
        .post(
            "/v1/templates/storage-template/1/instantiate",
            Some(&json!({ "sandbox": "storage", "workspace": "from-template" })),
        )
        .expect("instantiate from storage plugin");
    assert_eq!(
        client
            .read_file("storage", "from-template", "/home/marker")
            .expect("template marker"),
        b"storage-data"
    );
    client
        .delete("/v1/templates/storage-template/1")
        .expect("remove template");
    assert!(!remote_has(&state, "templates", "manifest.json"));

    client
        .delete("/v1/sandboxes/storage")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

fn find_local_snapshot(state: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
    let mut stack = vec![state.join("sandboxes"), state.join("projects")];
    while let Some(path) = stack.pop() {
        let Ok(entries) = fs::read_dir(path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir()
                && path.file_name().and_then(|value| value.to_str()) == Some(name)
                && path
                    .parent()
                    .and_then(|parent| parent.file_name())
                    .and_then(|value| value.to_str())
                    == Some("snapshots")
            {
                return Some(path);
            }
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    None
}

fn local_snapshot_exists(state: &std::path::Path, name: &str) -> bool {
    find_local_snapshot(state, name).is_some()
}

fn remove_local_snapshot(state: &std::path::Path, name: &str) {
    let path = find_local_snapshot(state, name)
        .unwrap_or_else(|| panic!("local snapshot {name} was not found"));
    fs::remove_dir_all(path).expect("remove local snapshot");
}

fn remote_has(state: &std::path::Path, store: &str, needle: &str) -> bool {
    let root = state.join("plugin-data/storage-live/remote").join(store);
    let mut stack = vec![root];
    while let Some(path) = stack.pop() {
        let Ok(entries) = fs::read_dir(path) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy() == needle {
                return true;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                stack.push(entry.path());
            }
        }
    }
    false
}
