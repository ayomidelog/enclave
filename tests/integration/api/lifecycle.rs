use super::*;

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
