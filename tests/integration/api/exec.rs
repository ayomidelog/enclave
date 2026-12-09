use super::*;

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
