//! The v1 HTTP control API against a live daemon.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use enclave::auth::{AuthManager, TokenScope};
use enclave_client::Client;
use enclave_protocol::http::Method;
use enclave_protocol::ErrorCode;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

fn boot(name: &str) -> (PathBuf, PathBuf, TestDaemon, Client) {
    let state = state_dir(name);
    let socket_dir = state_dir(&format!("{name}-socket"));
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    (state, socket_dir, daemon, client)
}

fn ensure_app(client: &Client) {
    client
        .put(
            "/v1/sandboxes/api-test",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/api-test/workspaces/app",
            Some(&json!({
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("ensure workspace");
}

fn write_api_file(client: &Client) {
    client
        .write_file("api-test", "app", "/home/api.txt", b"hello file api", true)
        .expect("write file");
}

fn sandbox_id(client: &Client) -> String {
    client.get("/v1/sandboxes/api-test").expect("sandbox id")["id"]
        .as_str()
        .expect("sandbox id string")
        .to_string()
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_ensures_sandbox_and_workspace() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-ensures_sandbox_and_workspace");

    let sandbox = client
        .put(
            "/v1/sandboxes/api-test",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    assert_eq!(sandbox["changed"], true);
    let sandbox_wait = client
        .get("/v1/sandboxes/api-test/wait?condition=running&timeout_ms=1000")
        .expect("wait for sandbox");
    assert_eq!(sandbox_wait["satisfied"], true);

    let workspace = client
        .put(
            "/v1/sandboxes/api-test/workspaces/app",
            Some(&json!({
                "limits": { "memory_mb": 256, "max_procs": 64 }
            })),
        )
        .expect("ensure workspace");
    assert_eq!(workspace["changes"][0]["applied"], "create");
    assert_eq!(workspace["workspace"]["status"], "running");

    let limits = client
        .put(
            "/v1/sandboxes/api-test/workspaces/app",
            Some(&json!({ "limits": { "memory_mb": 192 } })),
        )
        .expect("ensure nested limits");
    assert_eq!(limits["changed"], true);
    assert_eq!(
        limits["workspace"]["limits"]["memory_bytes"],
        192 * 1024 * 1024
    );
    let restored = client
        .put(
            "/v1/sandboxes/api-test/workspaces/app",
            Some(&json!({ "limits": { "memory_mb": 256 } })),
        )
        .expect("restore nested limits");
    assert_eq!(
        restored["workspace"]["limits"]["memory_bytes"],
        256 * 1024 * 1024
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_manages_workspace_network_policy() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-manages_workspace_network_policy");
    ensure_app(&client);
    let network = client
        .put(
            "/v1/sandboxes/api-test/workspaces/app",
            Some(&json!({ "network": { "default": "deny" } })),
        )
        .expect("ensure network policy");
    assert_eq!(network["changed"], true);
    assert_eq!(
        client
            .get("/v1/sandboxes/api-test/workspaces/app/network")
            .expect("get network policy")["default"],
        "deny"
    );
    client
        .put(
            "/v1/sandboxes/api-test/workspaces/app/network",
            Some(&json!({ "network": { "default": "allow" } })),
        )
        .expect("restore network policy");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_executes_with_io_env_secrets_and_cwd() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-executes_with_io_env_secrets_and_cwd");
    ensure_app(&client);
    let result = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "echo api-live"],
                "cwd": "/home"
            })),
        )
        .expect("exec");
    assert_eq!(result["exit_code"], 0);
    let stdout = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        result["stdout_base64"].as_str().expect("stdout base64"),
    )
    .expect("decode stdout");
    assert!(String::from_utf8_lossy(&stdout).contains("api-live"));

    let stdin = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"api-stdin\n");
    let result = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "cat"],
                "cwd": "/home",
                "stdin": { "inline_base64": stdin }
            })),
        )
        .expect("exec with stdin");
    assert_eq!(result["exit_code"], 0);
    let stdout = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        result["stdout_base64"].as_str().expect("stdout base64"),
    )
    .expect("decode stdin output");
    assert_eq!(stdout, b"api-stdin\n");

    let result = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "printf %s \"$NODE_ENV\""],
                "cwd": "/home",
                "env": { "NODE_ENV": "live-env" }
            })),
        )
        .expect("exec with environment");
    let stdout = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        result["stdout_base64"].as_str().expect("stdout base64"),
    )
    .expect("decode env output");
    assert_eq!(stdout, b"live-env");
    let invalid_env = client.post(
        "/v1/sandboxes/api-test/workspaces/app/exec",
        Some(&json!({
            "argv": ["/bin/sh", "-c", "true"],
            "cwd": "/home",
            "env": { "BAD-NAME": "x" }
        })),
    );
    assert_eq!(
        invalid_env
            .expect_err("invalid env name should fail")
            .code(),
        Some(ErrorCode::InvalidArgument)
    );

    AuthManager::new(&state)
        .store_token(&TokenScope::Shared, "github", "exec-secret-value", true)
        .expect("store exec secret");
    let result = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "printf %s \"$CALL_TOKEN\""],
                "cwd": "/home",
                "scrub": false,
                "secrets": [{ "name": "CALL_TOKEN", "source": "provider:github" }]
            })),
        )
        .expect("exec with per-command secret");
    assert_eq!(result["exit_code"], 0);
    let stdout = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        result["stdout_base64"].as_str().expect("stdout base64"),
    )
    .expect("decode secret output");
    assert_eq!(stdout, b"exec-secret-value");
    let result = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "printf %s \"$CALL_TOKEN\""],
                "cwd": "/home",
                "secrets": [{ "name": "CALL_TOKEN", "source": "provider:github" }]
            })),
        )
        .expect("exec with scrubbed per-command secret");
    let stdout = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        result["stdout_base64"].as_str().expect("stdout base64"),
    )
    .expect("decode scrubbed secret output");
    assert_eq!(stdout, b"[REDACTED]");

    let signal = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "kill -TERM $$"],
                "cwd": "/home"
            })),
        )
        .expect("signal exec");
    assert_eq!(signal["exit_code"], 143);
    assert_eq!(signal["signal"], "SIGTERM");

    let invalid_cwd = client.post(
        "/v1/sandboxes/api-test/workspaces/app/exec",
        Some(&json!({
            "argv": ["/bin/sh", "-c", "true"],
            "cwd": "/home/does-not-exist",
            "strict_cwd": true
        })),
    );
    assert_eq!(
        invalid_cwd.expect_err("strict cwd should fail").code(),
        Some(ErrorCode::InvalidCwd)
    );

    let default_cwd = client.post(
        "/v1/sandboxes/api-test/workspaces/app/exec",
        Some(&json!({
            "argv": ["/bin/sh", "-c", "true"],
            "cwd": "/home/does-not-exist",
        })),
    );
    assert_eq!(
        default_cwd.expect_err("strict is the default").code(),
        Some(ErrorCode::InvalidCwd)
    );

    let rewritten = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-c", "pwd"],
                "cwd": "/etc",
                "strict_cwd": false,
            })),
        )
        .expect("explicit opt-out rewrites");
    assert_eq!(rewritten["effective_cwd"], "/home");
    let elsewhere = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        rewritten["stdout_base64"].as_str().expect("stdout base64"),
    )
    .expect("decode opt-out output");
    assert_eq!(elsewhere, b"/home\n");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_lists_signals_and_cancels_processes() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-lists_signals_and_cancels_processes");
    ensure_app(&client);
    let background = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "sleep 300"],
                "background": true
            })),
        )
        .expect("background exec");
    let job_id = background["job_id"].as_str().expect("job id").to_string();

    let deadline = Instant::now() + Duration::from_secs(5);
    let process = loop {
        let processes = client
            .get("/v1/sandboxes/api-test/workspaces/app/processes")
            .expect("process list");
        if let Some(process) = processes
            .as_array()
            .expect("processes")
            .iter()
            .find(|process| process["job_id"] == job_id.as_str())
            .cloned()
        {
            break process;
        }
        assert!(
            Instant::now() < deadline,
            "background process {job_id} was not visible"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let pid = process["pid"].as_u64().expect("namespace pid");
    assert!(process["host_pid"].as_u64().is_some());

    let single = client
        .get(&format!(
            "/v1/sandboxes/api-test/workspaces/app/processes/{pid}"
        ))
        .expect("single process");
    assert_eq!(single["pid"], pid);
    assert!(single["state"].is_string());
    assert!(single.get("age_ms").is_some());

    let detached = client
        .get("/v1/sandboxes/api-test/workspaces/app/processes?detached=true")
        .expect("detached processes");
    assert!(detached
        .as_array()
        .expect("detached list")
        .iter()
        .any(|process| process["job_id"] == job_id.as_str()));
    let tree = client
        .get("/v1/sandboxes/api-test/workspaces/app/processes?tree=true")
        .expect("process tree");
    assert!(tree
        .as_array()
        .expect("tree list")
        .iter()
        .any(|process| process["children"].is_array()));

    client
        .post(
            &format!("/v1/sandboxes/api-test/workspaces/app/processes/{pid}/signal"),
            Some(&json!({ "signal": "TERM" })),
        )
        .expect("signal process");
    client
        .post(
            &format!("/v1/sandboxes/api-test/workspaces/app/jobs/{job_id}/cancel"),
            Some(&json!({})),
        )
        .expect("cancel job");

    let kill_background = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "sleep 300"],
                "background": true
            })),
        )
        .expect("background exec for kill-all");
    let kill_job = kill_background["job_id"]
        .as_str()
        .expect("kill-all job id")
        .to_string();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let processes = client
            .get("/v1/sandboxes/api-test/workspaces/app/processes")
            .expect("process list for kill-all");
        if processes
            .as_array()
            .expect("processes")
            .iter()
            .any(|process| process["job_id"] == kill_job.as_str())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "kill-all background process was not visible"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let kill_all = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/processes/kill-all",
            Some(&json!({ "grace_ms": 100 })),
        )
        .expect("kill all processes");
    assert!(
        kill_all["signaled"].as_u64().unwrap_or(0) >= 1,
        "kill-all should signal at least one process"
    );
    assert_eq!(kill_all["remaining"], 0);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_reads_and_writes_files() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-reads_and_writes_files");
    ensure_app(&client);
    client
        .write_file("api-test", "app", "/home/api.txt", b"hello file api", true)
        .expect("write file");
    assert_eq!(
        client
            .read_file("api-test", "app", "/home/api.txt")
            .expect("read file"),
        b"hello file api"
    );
    let too_large = client.request(
        Method::Put,
        "/v1/sandboxes/api-test/workspaces/app/files?path=/home/too-large.txt&max_bytes=4",
        Some(&json!({ "data": "too large" })),
        None,
    );
    assert_eq!(
        too_large
            .expect_err("max_bytes should reject the write")
            .code(),
        Some(ErrorCode::PayloadTooLarge)
    );
    assert!(
        client
            .read_file("api-test", "app", "/home/too-large.txt")
            .is_err(),
        "a rejected write must not create the file"
    );

    let listing = client
        .list_files("api-test", "app", "/home", false)
        .expect("list files");
    assert!(listing
        .as_array()
        .expect("entries")
        .iter()
        .any(|entry| entry["name"] == "api.txt"));

    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/exec",
            Some(&json!({
                "argv": [
                    "/bin/sh",
                    "-lc",
                    "mkdir -p /home/archive && printf archived > /home/archive/file.txt"
                ],
                "cwd": "/home"
            })),
        )
        .expect("create archive directory");
    let archive = client
        .get_bytes("/v1/sandboxes/api-test/workspaces/app/files?path=/home/archive&archive=tar")
        .expect("directory archive");
    assert!(archive.windows(8).any(|window| window == b"file.txt"));
    assert!(archive.windows(8).any(|window| window == b"archived"));
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_copies_host_paths() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-copies_host_paths");
    ensure_app(&client);
    client
        .write_file("api-test", "app", "/home/overwrite.txt", b"before", true)
        .expect("write overwrite target");
    let source = state.join("cp-overwrite-source.txt");
    std::fs::write(&source, b"after").expect("host overwrite source");
    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/cp",
            Some(&json!({
                "src": source.to_string_lossy(),
                "dst": "/home/overwrite.txt",
                "direction": "host_to_workspace",
                "overwrite": true
            })),
        )
        .expect("overwrite copy");
    assert_eq!(
        client
            .read_file("api-test", "app", "/home/overwrite.txt")
            .expect("overwritten file"),
        b"after"
    );

    let mode_source = state.join("cp-mode-source.txt");
    std::fs::write(&mode_source, b"mode").expect("host mode source");
    std::fs::set_permissions(&mode_source, std::fs::Permissions::from_mode(0o600))
        .expect("host mode source permissions");
    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/cp",
            Some(&json!({
                "src": mode_source.to_string_lossy(),
                "dst": "/home/default-mode.txt",
                "direction": "host_to_workspace",
                "preserve_mode": false
            })),
        )
        .expect("copy with default mode");
    let listing = client
        .list_files("api-test", "app", "/home", false)
        .expect("list default mode file");
    let copied = listing
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["name"] == "default-mode.txt")
        .expect("copied file entry");
    assert_eq!(copied["mode"].as_u64().expect("mode") & 0o777, 0o644);

    let directory_source = state.join("cp-directory-source");
    std::fs::create_dir_all(&directory_source).expect("host directory source");
    std::fs::write(directory_source.join("file.txt"), b"nested").expect("nested file");
    let not_recursive = client.post(
        "/v1/sandboxes/api-test/workspaces/app/cp",
        Some(&json!({
            "src": directory_source.to_string_lossy(),
            "dst": "/home/not-recursive",
            "direction": "host_to_workspace",
            "recursive": false
        })),
    );
    assert_eq!(
        not_recursive
            .expect_err("directory copy without recursive should fail")
            .code(),
        Some(ErrorCode::InvalidArgument)
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_streams_events_and_port_events() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-streams_events_and_port_events");
    ensure_app(&client);
    let mut events = UnixStream::connect(socket_dir.join("manager.sock")).expect("connect events");
    events
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("event timeout");
    events
        .write_all(
            b"GET /v1/events?since=0 HTTP/1.1\r\nEnclave-Protocol: 1\r\nConnection: close\r\n\r\n",
        )
        .expect("write event request");
    client
        .post("/v1/sandboxes/api-test/start", Some(&json!({})))
        .expect("start for events");
    let mut stream_text = String::new();
    let mut buffer = [0_u8; 4096];
    while !stream_text.contains("operation_phase") {
        let read = events.read(&mut buffer).expect("read event stream");
        if read == 0 {
            break;
        }
        stream_text.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
    assert!(
        stream_text.contains("operation_started"),
        "event stream did not deliver operation events: {stream_text}"
    );
    assert!(
        stream_text.contains("event: operation_phase"),
        "event stream did not deliver an operation phase: {stream_text}"
    );
    assert!(
        stream_text.contains("event: operation_finished"),
        "event stream did not deliver the finish event: {stream_text}"
    );

    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/ports",
            Some(&json!({ "spec": "127.0.0.1:39876:3000/tcp" })),
        )
        .expect("publish port");
    read_event(&mut events, &mut stream_text, "port_published");
    client
        .request(
            Method::Delete,
            "/v1/sandboxes/api-test/workspaces/app/ports",
            Some(&json!({ "binding": "127.0.0.1:39876" })),
            None,
        )
        .expect("unpublish port");
    read_event(&mut events, &mut stream_text, "port_closed");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_reports_status_and_stats() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-reports_status_and_stats");
    ensure_app(&client);
    let status = client
        .get("/v1/sandboxes/api-test/workspaces/app/status")
        .expect("status");
    assert_eq!(status["status"], "running");
    assert_eq!(status["limits"]["memory_bytes"], 256 * 1024 * 1024);
    let sandbox_stats = client
        .get("/v1/sandboxes/api-test/stats")
        .expect("sandbox stats");
    assert!(sandbox_stats["count"].as_u64().unwrap_or(0) >= 1);
    assert!(sandbox_stats["items"]
        .as_array()
        .expect("sandbox stats items")
        .iter()
        .all(|item| item["sandbox_id"] == sandbox_id(&client).as_str()));
    let stats = client.get("/v1/stats").expect("daemon stats");
    assert!(stats["count"].as_u64().unwrap_or(0) >= 1);
    assert!(stats["items"].is_array());
    assert!(stats["items"]
        .as_array()
        .expect("stats items")
        .iter()
        .any(|item| item["name"] == "app"));
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_clones_workspaces() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-clones_workspaces");
    ensure_app(&client);
    write_api_file(&client);
    let cloned = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/clone",
            Some(&json!({ "as": "app-copy" })),
        )
        .expect("clone workspace");
    assert_eq!(cloned["cloned"][0]["name"], "app-copy");
    assert_eq!(
        client
            .read_file("api-test", "app-copy", "/home/api.txt")
            .expect("cloned file"),
        b"hello file api"
    );
    client
        .delete("/v1/sandboxes/api-test/workspaces/app-copy")
        .expect("destroy clone");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_builds_and_instantiates_templates() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-builds_and_instantiates_templates");
    ensure_app(&client);
    write_api_file(&client);
    let template = client
        .post(
            "/v1/templates",
            Some(&json!({
                "sandbox": "api-test",
                "workspace": "app",
                "name": "api-template",
                "version": "1"
            })),
        )
        .expect("build template");
    assert_eq!(template["name"], "api-template");
    let from_template = client
        .post(
            "/v1/templates/api-template/1/instantiate",
            Some(&json!({ "sandbox": "api-test", "workspace": "from-template" })),
        )
        .expect("instantiate template");
    assert_eq!(from_template["workspace"]["name"], "from-template");
    assert_eq!(from_template["template"], "api-template");
    assert_eq!(
        client
            .read_file("api-test", "from-template", "/home/api.txt")
            .expect("template file"),
        b"hello file api"
    );
    client
        .delete("/v1/sandboxes/api-test/workspaces/from-template")
        .expect("destroy template workspace");
    let absent = client
        .get(
            "/v1/sandboxes/api-test/workspaces/from-template/wait?condition=absent&timeout_ms=1000",
        )
        .expect("wait for absent workspace");
    assert_eq!(absent["satisfied"], true);
    client
        .delete("/v1/templates/api-template/1")
        .expect("remove template");
    assert!(
        client
            .get("/v1/templates?scope=user")
            .expect("user template scope lists")
            .is_array(),
        "the user template scope must list"
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_tracks_operations_and_logs() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-tracks_operations_and_logs");
    ensure_app(&client);
    let operation = client
        .get("/v1/operations?limit=1")
        .expect("operations")
        .as_array()
        .and_then(|operations| operations.first())
        .cloned()
        .expect("an operation");
    let operation_id = operation["operation_id"]
        .as_str()
        .expect("operation id")
        .to_string();
    let logs = client
        .get(&format!("/v1/operations/{operation_id}/logs"))
        .expect("operation logs");
    assert!(logs["logs"]
        .as_array()
        .expect("log lines")
        .iter()
        .any(|line| line["message"] == "lifecycle operation started"));
    let cli = daemon.cli(&["--json", "logs", "--operation", &operation_id]);
    assert!(
        cli.status.success(),
        "{}",
        String::from_utf8_lossy(&cli.stderr)
    );

    let operations = client.get("/v1/operations?limit=10").expect("operations");
    assert!(
        operations
            .as_array()
            .expect("operation list")
            .iter()
            .any(|operation| operation["kind"] == "workspace.start"),
        "the lifecycle journal is visible through the API"
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_serves_daemon_info_health_and_log_level() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) =
        boot("enclave-int-api-serves_daemon_info_health_and_log_level");
    ensure_app(&client);
    let info = client.get("/v1/daemon").expect("daemon info");
    assert_eq!(info["capabilities"]["health_detailed"], true);
    let level = client
        .post("/v1/daemon/log-level", Some(&json!({ "filter": "debug" })))
        .expect("set log level");
    assert_eq!(level["filter"], "debug");
    client
        .post("/v1/daemon/log-level", Some(&json!({ "filter": "info" })))
        .expect("restore log level");
    let health = client.get("/v1/health").expect("detailed health");
    assert!(health["checks"].is_array());
    assert_eq!(health["state"], "ready");
    assert!(health["wedge_detector"]["stalled"].is_boolean());
    assert_eq!(health["wedge_detector"]["progress_wedge"], false);
    assert!(health["last_progress_at"].is_string(), "{health}");
    for name in ["reconciler", "cgroup_slice", "worker_pool"] {
        assert!(
            health["checks"]
                .as_array()
                .is_some_and(|checks| checks.iter().any(|check| check["name"] == name)),
            "missing health check {name}: {health}"
        );
    }
    let pool = health["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == "worker_pool"))
        .expect("worker_pool check");
    for class in ["control", "transfer", "exec"] {
        assert!(health["queues"][class]["depth"].is_u64());
        assert!(health["queues"][class]["capacity"]
            .as_u64()
            .is_some_and(|capacity| capacity > 0));
        assert!(health["queues"][class].get("oldest_ms").is_some());
        assert!(pool["classes"][class]["depth"].is_u64());
    }
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_enforces_leases() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-enforces_leases");
    ensure_app(&client);
    let lease = client
        .post(
            "/v1/leases",
            Some(&json!({
                "target": { "sandbox": "api-test", "workspace": "app" },
                "holder": "integration",
                "ttl_ms": 60000,
                "on_release": { "workspaces": "keep" }
            })),
        )
        .expect("acquire lease");
    let lease_id = lease["lease_id"].as_str().expect("lease id");
    let busy = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/stop",
            Some(&json!({})),
        )
        .expect_err("lease blocks stop");
    assert_eq!(busy.code(), Some(enclave_protocol::ErrorCode::SandboxBusy));
    let leases = daemon.cli(&["--json", "lease", "list"]);
    assert!(
        leases.status.success(),
        "{}",
        String::from_utf8_lossy(&leases.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&leases.stdout).expect("lease list envelope");
    assert!(envelope["data"]
        .as_array()
        .expect("lease list")
        .iter()
        .any(|lease| lease["lease_id"] == lease_id));
    daemon.cli_ok(&["--json", "lease", "revoke", lease_id]);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_verifies_and_exports_audit() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-verifies_and_exports_audit");
    ensure_app(&client);
    let audit = client.get("/v1/audit/verify").expect("audit verify");
    assert_eq!(audit["ok"], true);
    let export = client
        .get_text("/v1/audit/export")
        .expect("audit export endpoint");
    assert!(export
        .lines()
        .all(|line| { serde_json::from_str::<serde_json::Value>(line).is_ok() }));
    let export_path = state.join("audit-export.jsonl");
    daemon
        .cli(&[
            "audit",
            "export",
            "--output",
            export_path.to_str().expect("export path"),
        ])
        .status
        .success()
        .then_some(())
        .expect("audit export");
    let exported = std::fs::read_to_string(&export_path).expect("read audit export");
    assert!(exported
        .lines()
        .all(|line| { serde_json::from_str::<serde_json::Value>(line).is_ok() }));
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_cli_speaks_json_envelopes() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, daemon, client) = boot("enclave-int-api-cli_speaks_json_envelopes");
    ensure_app(&client);
    let cli = daemon.cli(&["--json", "workspace", "status", "api-test", "app"]);
    assert!(cli.status.success(), "cli json status failed: {cli:?}");
    let envelope: serde_json::Value =
        serde_json::from_slice(&cli.stdout).expect("one JSON envelope");
    assert_eq!(envelope["schema_version"], 1);
    assert_eq!(envelope["data"]["status"], "running");

    let missing = daemon.cli(&["--json", "workspace", "status", "api-test", "missing"]);
    assert_eq!(missing.status.code(), Some(4));
    let envelope: serde_json::Value =
        serde_json::from_slice(&missing.stdout).expect("one JSON envelope");
    assert_eq!(envelope["error"]["code"], "WORKSPACE_NOT_FOUND");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_runs_async_operations() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-runs_async_operations");
    ensure_app(&client);
    let accepted = client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/stop?async=true",
            Some(&json!({})),
        )
        .expect("async stop");
    assert_eq!(accepted["state"], "queued");
    let async_id = accepted["operation_id"]
        .as_str()
        .expect("async operation id")
        .to_string();
    let finished = client
        .get(&format!("/v1/operations/{async_id}/wait?timeout_ms=10000"))
        .expect("wait for async stop");
    assert_eq!(finished["state"], "succeeded", "{finished}");
    assert_eq!(
        client
            .get("/v1/sandboxes/api-test/workspaces/app/status")
            .expect("async stop status")["status"],
        "stopped"
    );
    client
        .post(
            "/v1/sandboxes/api-test/workspaces/app/start",
            Some(&json!({})),
        )
        .expect("restart after async stop");
    let invalid_async = client.get("/v1/daemon?async=true");
    assert_eq!(
        invalid_async
            .expect_err("read routes cannot be async")
            .code(),
        Some(ErrorCode::InvalidArgument)
    );
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_replays_idempotent_requests() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-replays_idempotent_requests");
    ensure_app(&client);
    let first = client
        .request(
            Method::Post,
            "/v1/sandboxes/api-test/start",
            Some(&json!({})),
            Some("api-idempotency"),
        )
        .expect("idempotent start");
    let replay = client
        .request(
            Method::Post,
            "/v1/sandboxes/api-test/start",
            Some(&json!({})),
            Some("api-idempotency"),
        )
        .expect("replayed start");
    assert_eq!(first, replay);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn control_api_destroys_sandboxes() {
    if !root_only() {
        return;
    }

    let (state, socket_dir, _daemon, client) = boot("enclave-int-api-destroys_sandboxes");
    ensure_app(&client);
    client
        .delete(&format!("/v1/sandboxes/{}", sandbox_id(&client)))
        .expect("destroy sandbox");
    let sandbox_absent = client
        .get("/v1/sandboxes/api-test/wait?condition=absent&timeout_ms=1000")
        .expect("wait for absent sandbox");
    assert_eq!(sandbox_absent["satisfied"], true);
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
}

fn read_event(stream: &mut UnixStream, text: &mut String, event: &str) {
    let mut buffer = [0_u8; 4096];
    while !text.contains(event) {
        let read = stream.read(&mut buffer).expect("read event stream");
        if read == 0 {
            break;
        }
        text.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
    assert!(
        text.contains(event),
        "event {event} was not delivered: {text}"
    );
}
