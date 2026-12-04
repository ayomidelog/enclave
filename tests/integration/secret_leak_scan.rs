//! Secret-leak scanner over daemon artifacts.
//!
//! Known sentinel secrets travel every value-ingress path (auth store,
//! exec env, exec stdin), then the test asserts none of them appears in
//! the daemon log, the audit chains, the operation journal, daemon/helper
//! process arguments or environments, or crash dumps. The auth store
//! itself is the vault and is the one place values may rest. Argv carries
//! only references (`$SCAN_ENV`): a secret embedded literally in argv is
//! recorded verbatim like shell history, since nothing distinguishes it
//! from any other argument (see the threat model).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use enclave_client::Client;
use serde_json::json;

use super::support::{enclave_binary, prepare_cached_rootfs, root_only, state_dir, TestDaemon};

struct Sentinels {
    token: String,
    env_value: String,
    stdin_value: String,
}

impl Sentinels {
    fn all(&self) -> Vec<(&str, &str)> {
        vec![
            ("auth token", &self.token),
            ("exec env", &self.env_value),
            ("exec stdin", &self.stdin_value),
        ]
    }
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn daemon_artifacts_contain_no_known_secrets() {
    if !root_only() {
        return;
    }
    let tag = uuid::Uuid::new_v4().to_string().replace('-', "");
    let sentinels = Sentinels {
        token: format!("scan-token-{tag}"),
        env_value: format!("scan-env-{tag}"),
        stdin_value: format!("scan-stdin-{tag}"),
    };

    let state = state_dir("enclave-int-secret-scan");
    let socket_dir = state_dir("enclave-int-secret-scan-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");
    let client = Client::new(&socket);

    store_token(&state, &sentinels.token);
    client
        .put(
            "/v1/sandboxes/scan-box",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm",
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/scan-box/workspaces/app",
            Some(&json!({
                "start": true,
                "auth_providers": ["github"],
            })),
        )
        .expect("ensure workspace with auth");

    // The injected token must not survive in captured output.
    let injected = client
        .post(
            "/v1/sandboxes/scan-box/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "echo $GITHUB_TOKEN"],
                "scrub": true,
            })),
        )
        .expect("exec with injected token");
    assert!(
        !injected.to_string().contains(&sentinels.token),
        "injected token survived scrubbing: {injected}"
    );

    // Inline values travel env, stdin, and argv; all are echoed back by the
    // workload so any logging or persistence of output is exercised.
    let stdin = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        sentinels.stdin_value.as_bytes(),
    );
    client
        .post(
            "/v1/sandboxes/scan-box/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "echo $SCAN_ENV; cat"],
                "env": { "SCAN_ENV": sentinels.env_value },
                "stdin": { "inline_base64": stdin },
            })),
        )
        .expect("exec with env and stdin");
    client
        .post(
            "/v1/sandboxes/scan-box/workspaces/app/snapshots",
            Some(&json!({ "name": "scan-snap" })),
        )
        .expect("snapshot");
    client
        .post(
            "/v1/templates",
            Some(&json!({
                "sandbox": "scan-box",
                "workspace": "app",
                "name": "scan-template",
                "version": "1",
            })),
        )
        .expect("template build");

    let daemon_pid = daemon.pid();
    let mut leaks = scan_artifacts(&state, &socket_dir, daemon_pid, &sentinels);

    client.delete("/v1/sandboxes/scan-box").ok();
    drop(daemon);
    // Crash dumps: no core files may rest in the daemon's directories.
    leaks.extend(scan_cores(&state, &socket_dir));
    let _ = std::fs::remove_dir_all(&socket_dir);
    let _ = std::fs::remove_dir_all(&state);

    assert!(
        leaks.is_empty(),
        "secrets leaked into daemon artifacts:\n{}",
        leaks.join("\n")
    );
}

/// Store one token for uid 0, the value travelling over stdin only.
fn store_token(state: &Path, value: &str) {
    let mut child = Command::new(enclave_binary())
        .arg("auth")
        .arg("store")
        .arg("--user")
        .arg("0")
        .arg("--provider")
        .arg("github")
        .arg("--state-dir")
        .arg(state)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn auth store");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(value.as_bytes())
        .expect("write token");
    assert!(child.wait().expect("wait").success(), "auth store failed");
}

/// Everywhere a secret must not rest, except the auth store vault itself.
fn scan_artifacts(
    state: &Path,
    socket_dir: &Path,
    daemon_pid: u32,
    sentinels: &Sentinels,
) -> Vec<String> {
    let mut leaks = Vec::new();
    for file in artifact_files(state, socket_dir) {
        let bytes = match std::fs::read(&file) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let text = String::from_utf8_lossy(&bytes);
        for (label, sentinel) in sentinels.all() {
            if text.contains(sentinel) {
                leaks.push(format!(
                    "{label} {} found in {}",
                    &sentinel[..16],
                    file.display()
                ));
            }
        }
    }
    leaks.extend(scan_processes(daemon_pid, sentinels));
    leaks
}

/// Log, audit, and journal files, excluding the auth store vault.
fn artifact_files(state: &Path, socket_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![state.to_path_buf(), socket_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                // Rootfs and snapshot trees hold workload bytes by design;
                // the workload echoed the sentinels, so they are expected
                // there and out of scope for daemon artifacts.
                let name = path.file_name().and_then(|name| name.to_str());
                if matches!(
                    name,
                    Some("rootfs" | "rootfs-upper" | "snapshots" | "templates" | "auth")
                ) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            let name = path.file_name().and_then(|name| name.to_str());
            if matches!(name, Some("daemon.log"))
                || name.is_some_and(|name| name.starts_with("audit.log") || name.ends_with(".log"))
                || path.extension().and_then(|ext| ext.to_str()) == Some("json")
            {
                files.push(path);
            }
        }
    }
    files
}

/// Command lines and environments of the daemon and its enclave helpers.
///
/// Workload processes are excluded by executable: only processes running the
/// enclave binary are daemon-side. The workload's own argv is the caller's
/// responsibility; the daemon must never copy it into helper argv.
fn scan_processes(daemon_pid: u32, sentinels: &Sentinels) -> Vec<String> {
    let daemon_exe =
        std::fs::read_link(format!("/proc/{daemon_pid}/exe")).expect("daemon exe link");
    let mut leaks = Vec::new();
    let entries = std::fs::read_dir("/proc").expect("read /proc");
    for entry in entries.flatten() {
        let pid = entry.file_name().to_string_lossy().into_owned();
        if pid.parse::<u32>().is_err() {
            continue;
        }
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"));
        if exe.as_deref().ok() != Some(daemon_exe.as_path()) {
            continue;
        }
        for field in ["cmdline", "environ"] {
            let bytes = std::fs::read(format!("/proc/{pid}/{field}")).unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes);
            for (label, sentinel) in sentinels.all() {
                if text.contains(sentinel) {
                    leaks.push(format!(
                        "{label} {} found in /proc/{pid}/{field}",
                        &sentinel[..16]
                    ));
                }
            }
        }
    }
    leaks
}

/// No core files in the daemon's directories; note where dumps would go.
fn scan_cores(state: &Path, socket_dir: &Path) -> Vec<String> {
    let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap_or_default();
    println!("core_pattern: {}", pattern.trim());
    let mut cores = Vec::new();
    for dir in [state, socket_dir] {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("core") {
                cores.push(format!("core file present: {}", entry.path().display()));
            }
        }
    }
    cores
}
