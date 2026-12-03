//! Building declarative templates and instantiating them.

use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn builds_a_declarative_template_and_instantiates_it() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-template-build");
    let socket_dir = state_dir("enclave-int-template-build-socket");
    let system_templates = state_dir("enclave-int-template-build-system");
    prepare_cached_rootfs(&state, "bookworm");
    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start_with_env(
        &[(
            "ENCLAVE_SYSTEM_TEMPLATES",
            system_templates.to_str().expect("system dir"),
        )],
        &[],
    );
    let client = Client::new(socket_dir.join("manager.sock"));
    client
        .put(
            "/v1/sandboxes/build",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");

    let base = r#"
[template]
name = "base"
version = "1.0.0"
description = "base image"

[template.workspace]
limits = { memory_mb = 256, max_procs = 64 }
setup = ["printf base > /home/base-marker"]
"#;
    let built = client
        .post(
            "/v1/templates/build",
            Some(&json!({ "sandbox": "build", "template": base })),
        )
        .expect("build base template");
    assert_eq!(built["name"], "base");
    assert_eq!(built["version"], "1.0.0");
    assert_eq!(
        built["provenance"]["setup"][0],
        "printf base > /home/base-marker"
    );

    let child = r#"
[template]
name = "child"
version = "1.1.0"
extends = "base@^1"

[template.workspace]
limits = { memory_mb = 384 }
env = { TEMPLATE_MARK = "child" }
setup = ["printf %s \"$TEMPLATE_MARK\" > /home/child-marker"]
seed = { from_snapshot = "base@^1" }
"#;
    let built = client
        .post(
            "/v1/templates/build",
            Some(&json!({ "sandbox": "build", "template": child })),
        )
        .expect("build child template");
    assert_eq!(built["provenance"]["bases"][0], "base@1.0.0");
    assert!(
        built["digest"]
            .as_str()
            .is_some_and(|digest| !digest.is_empty()),
        "builds must seal a content digest: {built}"
    );
    let lockfile = std::fs::read_to_string(state.join("templates/child/1.1.0/lockfile.json"))
        .expect("lockfile");
    let lockfile: serde_json::Value = serde_json::from_str(&lockfile).expect("lockfile json");
    assert_eq!(lockfile["template"], "child@1.1.0");
    assert_eq!(lockfile["bases"][0]["name"], "base");

    let instantiated = client
        .post(
            "/v1/templates/child/1.1.0/instantiate",
            Some(&json!({ "sandbox": "build", "workspace": "from-child" })),
        )
        .expect("instantiate child");
    assert_eq!(instantiated["template"], "child");
    assert_eq!(instantiated["digest"], built["digest"], "{instantiated}");
    assert_eq!(
        client
            .read_file("build", "from-child", "/home/base-marker")
            .expect("base marker"),
        b"base"
    );
    assert_eq!(
        client
            .read_file("build", "from-child", "/home/child-marker")
            .expect("child marker"),
        b"child"
    );
    let metadata =
        enclave::workspace::workspace_metadata(&state, "build", "from-child").expect("metadata");
    assert_eq!(metadata.limits.memory_bytes, Some(384 * 1024 * 1024));
    let recorded = metadata.template.expect("instantiate records its template");
    assert_eq!(recorded.name, "child");
    assert_eq!(recorded.version, "1.1.0");
    assert_eq!(recorded.digest, built["digest"].as_str().unwrap());

    let parameterized = r#"
[template]
name = "param"
version = "1.0.0"

[template.params.greeting]
type = "string"

[template.params.port]
type = "integer"
default = 3000

[template.workspace]
limits = { memory_mb = 256 }
setup = ["printf '%s' '{{ var.greeting }}:{{ var.port }}' > /home/greeting"]
"#;
    client
        .post(
            "/v1/templates/build",
            Some(&json!({
                "sandbox": "build",
                "template": parameterized,
                "params": { "greeting": "hello" }
            })),
        )
        .expect("build parameterized template");
    client
        .post(
            "/v1/templates/param/1.0.0/instantiate",
            Some(&json!({ "sandbox": "build", "workspace": "from-param" })),
        )
        .expect("instantiate parameterized template");
    assert_eq!(
        client
            .read_file("build", "from-param", "/home/greeting")
            .expect("greeting marker"),
        b"hello:3000"
    );
    client
        .post(
            "/v1/templates/build",
            Some(&json!({ "sandbox": "build", "template": parameterized })),
        )
        .expect_err("a missing required variable must fail the build");

    let scoped = r#"
[template]
name = "scoped"
version = "1.0.0"

[template.workspace]
limits = { memory_mb = 256 }
setup = ["printf scoped > /home/scoped-marker"]
"#;
    for scope in ["user", "system"] {
        let built = client
            .post(
                "/v1/templates/build",
                Some(&json!({
                    "sandbox": "build",
                    "template": scoped,
                    "scope": scope
                })),
            )
            .expect("build into scope");
        assert_eq!(built["scope"], scope);
    }
    let user_only = client
        .get("/v1/templates?scope=user")
        .expect("list user scope");
    assert!(
        user_only
            .as_array()
            .expect("user list")
            .iter()
            .any(|entry| entry["name"] == "scoped" && entry["scope"] == "user"),
        "{user_only}"
    );
    let merged = client.get("/v1/templates").expect("merged list");
    assert!(
        merged
            .as_array()
            .expect("merged")
            .iter()
            .any(|entry| entry["name"] == "scoped" && entry["scope"] == "system")
            && merged
                .as_array()
                .expect("merged")
                .iter()
                .any(|entry| entry["name"] == "child" && entry["scope"] == "project"),
        "{merged}"
    );
    client
        .post(
            "/v1/templates/scoped/1.0.0/instantiate",
            Some(&json!({ "sandbox": "build", "workspace": "from-scoped" })),
        )
        .expect("instantiate resolves user scope by precedence");
    assert_eq!(
        client
            .read_file("build", "from-scoped", "/home/scoped-marker")
            .expect("scoped marker"),
        b"scoped"
    );
    daemon.cli_ok(&[
        "template",
        "remove",
        "scoped",
        "--version",
        "1.0.0",
        "--scope",
        "user",
    ]);
    daemon.cli_ok(&[
        "template",
        "remove",
        "scoped",
        "--version",
        "1.0.0",
        "--scope",
        "system",
    ]);
    assert!(
        !system_templates.join("scoped").exists(),
        "system scope removal must clean its directory"
    );

    client
        .delete("/v1/sandboxes/build")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
    let _ = std::fs::remove_dir_all(system_templates);
}
