use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;

mod auth;
mod bootstrap;
mod commands;
mod storage;

mod install;

fn temp_state(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-plugin-test-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&path).expect("state");
    path
}

fn write_script(path: &Path, body: &str) {
    fs::write(path, body).expect("plugin script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn write_manifest(path: &Path, body: &str) {
    fs::write(path, body).expect("plugin manifest");
}

#[test]
fn signed_artifacts_are_required_when_a_trust_key_exists() {
    let state = temp_state("signature");
    let plugin_dir = state.join("plugins/signed");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("check.sh");
    write_script(
        &script,
        "#!/bin/sh\nread line\nprintf '%s\\n' '{\"result\":{\"decision\":\"allow\"}}'\n",
    );
    write_manifest(
        &plugin_dir.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"signed-policy\"\nkind = \"policy\"\ncommand = \"{}\"\ntimeout_secs = 5\n",
            script.display()
        ),
    );

    let keypair = Ed25519KeyPair::from_seed_unchecked(&[7_u8; 32]).expect("keypair");
    let signature = keypair.sign(&artifact_digest(&plugin_dir).expect("digest"));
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

    let plugins = list(&state).expect("signed plugin lists");
    let plugin = plugins
        .iter()
        .find(|plugin| plugin.name == "signed-policy")
        .expect("signed plugin is discovered");
    assert!(plugin.signed);

    fs::write(&script, "#!/bin/sh\nread line\nexit 0\n").expect("tamper");
    let error = list(&state).expect_err("tampering must invalidate the signature");
    assert!(
        format!("{error:#}").contains("does not match a trusted key"),
        "{error:#}"
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn filesystem_permissions_reject_root_and_relative_paths() {
    let state = temp_state("permissions");
    let plugin_dir = state.join("plugins/bad-paths");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("check.sh");
    write_script(&script, "#!/bin/sh\nread line\nexit 0\n");
    let manifest = plugin_dir.join("plugin.toml");
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"bad-paths\"\nkind = \"policy\"\ncommand = \"{}\"\n\n[plugin.permissions]\nfilesystem_read = [\"/\"]\n",
            script.display()
        ),
    );
    let error = validate_path(&manifest).expect_err("root filesystem grant must fail");
    assert!(
        format!("{error:#}").contains("must be absolute and not '/'"),
        "{error:#}"
    );
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"bad-paths\"\nkind = \"policy\"\ncommand = \"{}\"\n\n[plugin.permissions]\nfilesystem_write = [\"relative\"]\n",
            script.display()
        ),
    );
    assert!(validate_path(&manifest).is_err());
    let _ = fs::remove_dir_all(state);
}

#[test]
fn dot_names_and_root_path_aliases_are_rejected() {
    let state = temp_state("aliases");
    let plugin_dir = state.join("plugins/dot");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("check.sh");
    write_script(&script, "#!/bin/sh\nread line\nexit 0\n");
    let manifest = plugin_dir.join("plugin.toml");
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"..\"\nkind = \"policy\"\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    let error = validate_path(&manifest).expect_err("dot name must be rejected");
    assert!(
        format!("{error:#}").contains("not '.' or '..'"),
        "{error:#}"
    );

    let alias = state.join("root-alias");
    std::os::unix::fs::symlink("/", &alias).expect("root symlink");
    let data = state.join("plugin-data/alias");
    fs::create_dir_all(&data).expect("data dir");
    let permissions = PluginPermissions {
        filesystem_read: vec![alias],
        ..PluginPermissions::default()
    };
    let error = match landlock::FilesystemSandbox::prepare(&plugin_dir, &data, &permissions) {
        Ok(_) => panic!("a path resolving to / must be rejected"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("resolves to '/'"),
        "{error:#}"
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn a_long_lived_plugin_is_reused_restarted_and_sandboxed() {
    let state = temp_state("long-lived");
    let plugin_dir = state.join("plugins/supervisor");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let granted = state.join("granted");
    fs::create_dir_all(&granted).expect("granted dir");
    fs::write(granted.join("token"), "granted").expect("granted token");
    fs::write(state.join("secret"), "secret").expect("denied secret");
    let data_dir = process::plugin_data_dir(&state, "supervisor");

    let script = plugin_dir.join("supervisor.py");
    write_script(
        &script,
        r#"import json
import os
import sys

data, denied, granted = sys.argv[1:4]
with open(os.path.join(data, "starts"), "a", encoding="utf-8") as starts:
    starts.write(f"{os.getpid()}\n")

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
    elif readable(denied):
        result = {"decision": "deny", "message": "denied path was readable"}
    elif not readable(os.path.join(granted, "token")):
        result = {"decision": "deny", "message": "granted path was blocked"}
    else:
        result = {"decision": "allow", "pid": os.getpid()}
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
"#,
    );
    write_manifest(
        &plugin_dir.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"supervisor\"\nkind = \"policy\"\nmode = \"long_lived\"\ncommand = \"/usr/bin/python3\"\nargs = [\"-B\", \"{}\", \"{}\", \"{}\", \"{}\"]\ntimeout_secs = 2\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 256\nmax_memory_mb = 512\nfilesystem_read = [\"{}\"]\n",
            script.display(),
            data_dir.display(),
            state.join("secret").display(),
            granted.display(),
            granted.display()
        ),
    );

    let plugin = validate_path(&plugin_dir).expect("valid long-lived plugin");
    let supervisor = supervisor::Supervisor::default();
    let request = serde_json::json!({
        "method": "hook.pre_workspace_start",
        "params": { "workspace": { "name": "one" } },
    });
    let first = supervisor
        .call(&state, &plugin, &request)
        .expect("first call");
    let second = supervisor
        .call(&state, &plugin, &request)
        .expect("second call");
    assert_eq!(
        first.pointer("/result/decision"),
        Some(&serde_json::json!("allow")),
        "{first}"
    );
    assert_eq!(
        second.pointer("/result/decision"),
        Some(&serde_json::json!("allow")),
        "{second}"
    );
    let first_pid = first
        .pointer("/result/pid")
        .and_then(|value| value.as_u64())
        .expect("pid");
    let second_pid = second
        .pointer("/result/pid")
        .and_then(|value| value.as_u64())
        .expect("pid");
    assert_eq!(first_pid, second_pid, "the plugin process must be reused");
    let starts = fs::read_to_string(data_dir.join("starts")).expect("starts");
    assert_eq!(starts.lines().count(), 1, "{starts}");

    unsafe {
        libc::kill(first_pid as i32, libc::SIGKILL);
    }
    std::thread::sleep(Duration::from_millis(100));
    let unavailable = supervisor
        .call(&state, &plugin, &request)
        .expect_err("a killed plugin must fail closed");
    assert_eq!(
        crate::error::code_of(&unavailable),
        crate::error::ErrorCode::PluginUnavailable
    );
    std::thread::sleep(Duration::from_millis(500));
    let restarted = supervisor.call(&state, &plugin, &request).expect("restart");
    assert_eq!(
        restarted.pointer("/result/decision"),
        Some(&serde_json::json!("allow"))
    );
    let restarted_pid = restarted
        .pointer("/result/pid")
        .and_then(|value| value.as_u64())
        .expect("pid");
    assert_ne!(first_pid, restarted_pid);
    let starts = fs::read_to_string(data_dir.join("starts")).expect("starts");
    assert_eq!(starts.lines().count(), 2, "{starts}");

    supervisor.shutdown();
    assert!(!Path::new(&format!("/proc/{restarted_pid}")).exists());
    let _ = fs::remove_dir_all(state);
}

#[test]
fn a_long_lived_plugin_that_never_answers_times_out() {
    let state = temp_state("timeout");
    let plugin_dir = state.join("plugins/timeout");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    write_manifest(
        &plugin_dir.join("plugin.toml"),
        "[plugin]\nname = \"timeout\"\nkind = \"policy\"\nmode = \"long_lived\"\ncommand = \"/bin/sleep\"\nargs = [\"60\"]\ntimeout_secs = 1\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 256\n",
    );
    let plugin = validate_path(&plugin_dir).expect("valid plugin");
    let supervisor = supervisor::Supervisor::default();
    let started = std::time::Instant::now();
    let error = supervisor
        .call(
            &state,
            &plugin,
            &serde_json::json!({"method": "hook.pre_workspace_start", "params": {}}),
        )
        .expect_err("a silent plugin must time out");
    assert_eq!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::PluginUnavailable
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    supervisor.shutdown();
    let _ = fs::remove_dir_all(state);
}

#[test]
fn sink_plugins_require_a_supported_sink_and_resident_mode() {
    let state = temp_state("sinks");
    let plugin_dir = state.join("plugins/sink");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("sink.sh");
    write_script(&script, "#!/bin/sh\nread line\nexit 0\n");
    let manifest = plugin_dir.join("plugin.toml");
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"sink\"\nkind = \"sink\"\nmode = \"long_lived\"\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    assert!(
        validate_path(&manifest).is_err(),
        "a sink without declared sinks must fail"
    );
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"sink\"\nkind = \"sink\"\nmode = \"long_lived\"\nsinks = [\"unknown\"]\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    assert!(validate_path(&manifest).is_err(), "unknown sinks must fail");
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"sink\"\nkind = \"sink\"\nmode = \"oneshot\"\nsinks = [\"audit\"]\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    assert!(
        validate_path(&manifest).is_err(),
        "one-shot sinks must fail"
    );
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"sink\"\nkind = \"sink\"\nmode = \"long_lived\"\nsinks = [\"audit\", \"events\"]\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    let plugin = validate_path(&manifest).expect("valid sink");
    assert_eq!(plugin.sinks, vec!["audit", "events"]);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn lifecycle_plugins_require_supported_hooks() {
    let state = temp_state("hooks");
    let plugin_dir = state.join("plugins/hooks");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("hook.sh");
    write_script(&script, "#!/bin/sh\nread line\nexit 0\n");
    let manifest = plugin_dir.join("plugin.toml");
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"hooks\"\nkind = \"lifecycle\"\nmode = \"oneshot\"\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    assert!(
        validate_path(&manifest).is_err(),
        "a lifecycle plugin without hooks must fail"
    );
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"hooks\"\nkind = \"policy\"\nhooks = [\"pre_start\"]\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    assert!(
        validate_path(&manifest).is_err(),
        "non-lifecycle plugins cannot declare hooks"
    );
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"hooks\"\nkind = \"lifecycle\"\nhooks = [\"pre_unknown\"]\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    assert!(validate_path(&manifest).is_err(), "unknown hooks must fail");
    write_manifest(
        &manifest,
        &format!(
            "[plugin]\nname = \"hooks\"\nkind = \"lifecycle\"\nhooks = [\"pre_start\", \"post_destroy\"]\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    let plugin = validate_path(&manifest).expect("valid lifecycle plugin");
    assert_eq!(plugin.hooks, vec!["pre_start", "post_destroy"]);
    let _ = fs::remove_dir_all(state);
}

#[test]
fn remote_plugin_urls_require_safe_transport_and_a_pinned_digest_format() {
    let remote = download::parse(
        "https://example.invalid/plugins/demo.tar.gz#sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .expect("parse")
    .expect("remote");
    assert_eq!(remote.file_name, "demo.tar.gz");
    assert_eq!(
        remote.digest.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    assert!(download::parse("http://example.invalid/demo.tar.gz").is_err());
    assert!(download::parse("http://127.0.0.1:8080/demo.tar.gz")
        .expect("loopback http")
        .is_some());
    assert!(download::parse("https://example.invalid/demo.zip").is_err());
    assert!(
        download::parse("https://example.invalid/demo.tar.gz#sha256=abc").is_err(),
        "short digests must fail"
    );
    assert!(download::parse("https://example.invalid/demo.tar.gz#md5=abc").is_err());
    assert!(download::parse("/var/lib/enclave/demo.tar.gz")
        .expect("local path")
        .is_none());
}

#[test]
fn plugin_config_schemas_are_validated() {
    let state = temp_state("config-schema");
    let plugin_dir = state.join("plugins/configured");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let schema = plugin_dir.join("schema.json");
    fs::write(
        &schema,
        r#"{"type":"object","required":["level"],"properties":{"level":{"type":"string","enum":["info","debug"]}}}"#,
    )
    .expect("schema");
    let script = plugin_dir.join("check.sh");
    write_script(
        &script,
        "#!/bin/sh
read line
exit 0
",
    );
    write_manifest(
        &plugin_dir.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"configured\"\nkind = \"policy\"\ncommand = \"{}\"\nconfig_schema = \"schema.json\"\n",
            script.display()
        ),
    );
    let plugin = validate_path(&plugin_dir.join("plugin.toml")).expect("valid manifest");
    assert_eq!(plugin.config_schema.as_deref(), Some("schema.json"));

    let config = serde_json::json!({"level": "info"});
    crate::plugin::config::validate(&plugin, &state, &config).expect("valid config");
    let bad = serde_json::json!({"level": "trace"});
    assert!(crate::plugin::config::validate(&plugin, &state, &bad).is_err());

    let no_schema_dir = state.join("plugins/no-schema");
    fs::create_dir_all(&no_schema_dir).expect("plugin dir");
    let script = no_schema_dir.join("check.sh");
    write_script(
        &script,
        "#!/bin/sh
read line
exit 0
",
    );
    write_manifest(
        &no_schema_dir.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"no-schema\"\nkind = \"policy\"\ncommand = \"{}\"\n",
            script.display()
        ),
    );
    let plugin = validate_path(&no_schema_dir.join("plugin.toml")).expect("valid manifest");
    assert!(plugin.config_schema.is_none());
    // Without a schema, any JSON is accepted.
    crate::plugin::config::validate(&plugin, &state, &serde_json::json!({"anything": 1}))
        .expect("no schema");
    let _ = fs::remove_dir_all(state);
}

#[test]
fn decision_patches_only_touch_declared_limit_fields() {
    let response = serde_json::json!({
        "result": {
            "decision": "allow",
            "patch": [
                {"op": "replace", "path": "/limits/memory_bytes", "value": 536870912},
                {"op": "add", "path": "/limits/cpu_percent", "value": 50.0},
            ],
        },
    });
    let (decision, _, patch) = super::parse_decision(&response).expect("decision");
    assert_eq!(decision, "allow");
    let mut limits = crate::workspace::WorkspaceLimits::default();
    super::apply_limits_patch("policy-test", &mut limits, &patch.expect("patch"))
        .expect("patch applies");
    assert_eq!(limits.memory_bytes, Some(536870912));
    assert_eq!(limits.cpu_percent, Some(50.0));
    for bad in [
        serde_json::json!([{"op": "remove", "path": "/limits/memory_bytes"}]),
        serde_json::json!([{"op": "replace", "path": "/name", "value": "x"}]),
        serde_json::json!([{"op": "replace", "path": "/limits/memory_bytes", "value": "big"}]),
        serde_json::json!({"op": "replace"}),
    ] {
        assert!(
            super::apply_limits_patch("policy-test", &mut limits, &bad).is_err(),
            "{bad}"
        );
    }
}

fn probe_plugin(state: &Path, name: &str, permissions_toml: &str, script_body: &str) -> PluginView {
    let plugin_dir = state.join(format!("plugins/{name}"));
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("probe.py");
    write_script(&script, script_body);
    let data_dir = process::plugin_data_dir(state, name);
    write_manifest(
        &plugin_dir.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"{name}\"\nkind = \"policy\"\ncommand = \"/usr/bin/python3\"\nargs = [\"-B\", \"{}\", \"{}\"]\ntimeout_secs = 10\n\n[plugin.permissions]\nnetwork = true\n{permissions_toml}\n",
            script.display(),
            data_dir.display()
        ),
    );
    validate_path(&plugin_dir).expect("valid probe plugin")
}

const SECCOMP_PROBE: &str = r#"import json, os, sys

data = sys.argv[1]
for line in sys.stdin:
    if not line.strip():
        continue
    request = json.loads(line)
    try:
        os.mkfifo(os.path.join(data, "probe-fifo"))
        verdict = "allowed"
    except OSError:
        verdict = "denied"
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {"mkfifo": verdict}}), flush=True)
"#;

#[test]
fn seccomp_filter_denies_host_escape_syscalls_by_default() {
    // mkfifo succeeds for an unprivileged process and Landlock grants FIFO
    // creation in the data dir, so only the seccomp filter can deny it.
    let state = temp_state("seccomp-on");
    let plugin = probe_plugin(&state, "seccomp-on", "", SECCOMP_PROBE);
    assert!(plugin.permissions.seccomp);
    let response = process::call_oneshot(&state, &plugin, "policy.decide", &serde_json::json!({}))
        .expect("oneshot call");
    assert_eq!(
        response.pointer("/result/mkfifo"),
        Some(&serde_json::json!("denied")),
        "{response}"
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn seccomp_opt_out_leaves_syscalls_available() {
    let state = temp_state("seccomp-off");
    let plugin = probe_plugin(&state, "seccomp-off", "seccomp = false\n", SECCOMP_PROBE);
    assert!(!plugin.permissions.seccomp);
    let response = process::call_oneshot(&state, &plugin, "policy.decide", &serde_json::json!({}))
        .expect("oneshot call");
    assert_eq!(
        response.pointer("/result/mkfifo"),
        Some(&serde_json::json!("allowed")),
        "{response}"
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn run_as_drops_to_the_configured_uid() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let state = temp_state("run-as");
    let plugin = probe_plugin(
        &state,
        "run-as",
        "run_as_uid = 65534\n",
        r#"import json, os, sys

for line in sys.stdin:
    if not line.strip():
        continue
    request = json.loads(line)
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {"uid": os.getuid(), "gid": os.getgid()}}), flush=True)
"#,
    );
    let response = process::call_oneshot(&state, &plugin, "policy.decide", &serde_json::json!({}))
        .expect("oneshot call");
    assert_eq!(
        response.pointer("/result/uid"),
        Some(&serde_json::json!(65534)),
        "{response}"
    );
    assert_eq!(
        response.pointer("/result/gid"),
        Some(&serde_json::json!(65534)),
        "{response}"
    );
    let _ = fs::remove_dir_all(state);
}

#[test]
fn plugin_cgroup_carries_limits_and_shares() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return;
    }
    let cgroup = cgroup::ensure_plugin_cgroup("cgroup-test", 64, 8, 500)
        .expect("prepare")
        .expect("cgroup available");
    assert_eq!(
        fs::read_to_string(cgroup.join("memory.max"))
            .expect("memory.max")
            .trim(),
        (64 * 1024 * 1024).to_string()
    );
    assert_eq!(
        fs::read_to_string(cgroup.join("pids.max"))
            .expect("pids.max")
            .trim(),
        "8"
    );
    assert_eq!(
        fs::read_to_string(cgroup.join("cpu.weight"))
            .expect("cpu.weight")
            .trim(),
        "500"
    );
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("sleep");
    cgroup::place_in_cgroup(&cgroup, child.id()).expect("place");
    let procs = fs::read_to_string(cgroup.join("cgroup.procs")).expect("procs");
    assert!(procs
        .lines()
        .any(|line| line.trim() == child.id().to_string()));
    child.kill().expect("kill sleep");
    let _ = child.wait();
}

#[test]
fn isolation_permissions_are_validated() {
    let state = temp_state("isolation-manifest");
    let plugin_dir = state.join("plugins/isolated");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let script = plugin_dir.join("check.sh");
    write_script(&script, "#!/bin/sh\nexit 0\n");
    for (label, permissions, message) in [
        ("shares-zero", "cpu_shares = 0\n", "cpu_shares"),
        ("shares-huge", "cpu_shares = 10001\n", "cpu_shares"),
        ("uid-zero", "run_as_uid = 0\n", "must not be 0"),
        ("gid-without-uid", "run_as_gid = 1000\n", "needs run_as_uid"),
    ] {
        write_manifest(
            &plugin_dir.join("plugin.toml"),
            &format!(
                "[plugin]\nname = \"isolated\"\nkind = \"policy\"\ncommand = \"{}\"\n\n[plugin.permissions]\n{permissions}\n",
                script.display()
            ),
        );
        let error = validate_path(&plugin_dir).expect_err(label);
        assert!(format!("{error:#}").contains(message), "{label}: {error:#}");
    }
    let _ = fs::remove_dir_all(state);
}
