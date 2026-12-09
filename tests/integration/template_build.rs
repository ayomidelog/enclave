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

    let archive = socket_dir.join("child.tar.gz");
    daemon.cli_ok(&[
        "template",
        "export",
        "child",
        "--version",
        "1.1.0",
        "--output",
        archive.to_str().expect("archive path"),
    ]);
    daemon.cli_ok(&["template", "remove", "child", "--version", "1.1.0"]);
    daemon.cli_ok(&[
        "template",
        "import",
        archive.to_str().expect("archive path"),
    ]);
    client
        .post(
            "/v1/templates/child/1.1.0/instantiate",
            Some(&json!({ "sandbox": "build", "workspace": "from-import" })),
        )
        .expect("instantiate the imported template");
    assert_eq!(
        client
            .read_file("build", "from-import", "/home/child-marker")
            .expect("imported marker"),
        b"child"
    );

    let bytes = std::fs::read(&archive).expect("read archive");
    let digest = format!("sha256:{}", sha256_hex(&bytes));
    daemon.cli_ok(&["template", "remove", "child", "--version", "1.1.0"]);
    daemon.cli_ok(&[
        "template",
        "fetch",
        "--url",
        &format!("file://{}", archive.display()),
        "--digest",
        &digest,
    ]);
    let fetched = client
        .get("/v1/templates/child/1.1.0")
        .expect("fetched template");
    assert_eq!(fetched["name"], "child");
    let bad_pin = daemon.cli(&[
        "template",
        "fetch",
        "--url",
        &format!("file://{}", archive.display()),
        "--digest",
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    ]);
    assert!(
        !bad_pin.status.success(),
        "a wrong digest pin must fail the fetch"
    );

    let repo = socket_dir.join("repo");
    std::fs::create_dir_all(&repo).expect("repo dir");
    std::fs::copy(&archive, repo.join("child.tar.gz")).expect("stage archive");
    for args in [
        vec!["init"],
        vec!["add", "child.tar.gz"],
        vec![
            "-c",
            "user.email=test@example.test",
            "-c",
            "user.name=test",
            "commit",
            "-m",
            "template",
        ],
    ] {
        let output = std::process::Command::new("git")
            .args(&args)
            .current_dir(&repo)
            .output()
            .expect("git");
        assert!(output.status.success(), "git {args:?} failed");
    }
    daemon.cli_ok(&["template", "remove", "child", "--version", "1.1.0"]);
    daemon.cli_ok(&[
        "template",
        "fetch",
        "--git",
        &format!("file://{}", repo.display()),
    ]);
    client
        .get("/v1/templates/child/1.1.0")
        .expect("git-fetched template");

    let trust = state.join("template-trust");
    std::fs::create_dir_all(&trust).expect("trust dir");
    let keys = socket_dir.join("keys");
    std::fs::create_dir_all(&keys).expect("keys dir");
    let output = std::process::Command::new("minisign")
        .args(["-G", "-W"])
        .arg("-p")
        .arg(keys.join("test.pub"))
        .arg("-s")
        .arg(keys.join("test.key"))
        .output()
        .expect("minisign keygen");
    assert!(output.status.success(), "minisign -G failed");
    std::fs::copy(keys.join("test.pub"), trust.join("test.pub")).expect("trust key");
    let denied = daemon.cli(&[
        "template",
        "import",
        archive.to_str().expect("archive path"),
    ]);
    assert!(
        !denied.status.success(),
        "a trust store must require a signature"
    );
    let output = std::process::Command::new("minisign")
        .args(["-S", "-m"])
        .arg(&archive)
        .arg("-s")
        .arg(keys.join("test.key"))
        .arg("-x")
        .arg(format!("{}.minisig", archive.display()))
        .output()
        .expect("minisign sign");
    assert!(output.status.success(), "minisign -S failed");
    daemon.cli_ok(&["template", "import", archive.to_str().expect("archive")]);

    let repeat = parameterized.replace("1.0.0", "1.0.1");
    let rebuilt = client
        .post(
            "/v1/templates/build",
            Some(&json!({
                "sandbox": "build",
                "template": repeat,
                "params": { "greeting": "hello" }
            })),
        )
        .expect("rebuild identical inputs");
    assert!(
        rebuilt["source_workspace"]
            .as_str()
            .is_some_and(|source| source.starts_with("setup-cache:")),
        "identical inputs must reuse the cached setup: {rebuilt}"
    );
    let original = client.get("/v1/templates/param/1.0.0").expect("original");
    assert_eq!(
        rebuilt["snapshot_digest"], original["snapshot_digest"],
        "a cache hit must install identical content"
    );
    client
        .post(
            "/v1/templates/param/1.0.1/instantiate",
            Some(&json!({ "sandbox": "build", "workspace": "from-cache" })),
        )
        .expect("instantiate the cached build");
    let status = client
        .get("/v1/sandboxes/build/workspaces/from-param/status")
        .expect("status");
    assert_eq!(status["template"]["version"], "1.0.0");
    assert_eq!(status["template_update"], "1.0.1", "{status}");
    assert_eq!(
        client
            .read_file("build", "from-cache", "/home/greeting")
            .expect("cached marker"),
        b"hello:3000"
    );

    client
        .delete("/v1/sandboxes/build")
        .expect("destroy sandbox");
    let _ = std::fs::remove_dir_all(state);
    let _ = std::fs::remove_dir_all(socket_dir);
    let _ = std::fs::remove_dir_all(system_templates);
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut digest = sha2::Sha256::new();
    digest.update(bytes);
    format!("{:x}", digest.finalize())
}
