use super::*;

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
