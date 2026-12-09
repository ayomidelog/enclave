use super::*;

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
