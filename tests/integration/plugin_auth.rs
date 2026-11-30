//! Auth-provider plugins and credential scrubbing.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::Duration;

use base64::Engine;
use enclave_client::Client;
use serde_json::json;

use super::support::{prepare_cached_rootfs, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn an_auth_plugin_provides_rotating_credentials_and_scrubs_them() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-plugin-auth");
    let socket_dir = state_dir("enclave-int-plugin-auth-socket");
    prepare_cached_rootfs(&state, "bookworm");
    let plugin_dir = state.join("plugins/auth-live");
    fs::create_dir_all(&plugin_dir).expect("plugin dir");
    let data_dir = state.join("plugin-data/auth-live");
    let token_file = plugin_dir.join("token.txt");
    let calls_file = data_dir.join("calls");
    fs::write(&token_file, "auth-secret-one").expect("token");
    let script = plugin_dir.join("auth.sh");
    fs::write(
        &script,
        r#"#!/bin/sh
data="$1"
token="$2"
echo start >> "$data/starts"
while IFS= read -r line; do
  case "$line" in
    *plugin.hello*) printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocol":1,"providers":["github"]}}' ;;
    *auth.token*)
      IFS= read -r value < "$token"
      echo call >> "$data/calls"
      printf '{"jsonrpc":"2.0","id":1,"result":{"token":"%s","expires_in_secs":1}}\n' "$value"
      ;;
  esac
done
"#,
    )
    .expect("script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        plugin_dir.join("plugin.toml"),
        format!(
            "[plugin]\nname = \"auth-live\"\nversion = \"0.1.0\"\nkind = \"auth\"\nmode = \"long_lived\"\nproviders = [\"github\"]\ncommand = \"/bin/sh\"\nargs = [\"{}\", \"{}\", \"{}\"]\ntimeout_secs = 5\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 64\nsecrets_read = [\"github\"]\n",
            script.display(),
            data_dir.display(),
            token_file.display()
        ),
    )
    .expect("manifest");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let client = Client::new(socket_dir.join("manager.sock"));
    let plugins = client.get("/v1/plugins").expect("plugins");
    let plugin = plugins
        .as_array()
        .and_then(|plugins| plugins.iter().find(|plugin| plugin["name"] == "auth-live"))
        .expect("auth plugin");
    assert_eq!(plugin["kind"], "auth");
    assert_eq!(plugin["providers"], json!(["github"]));
    assert_eq!(plugin["permissions"]["secrets_read"], json!(["github"]));

    client
        .put(
            "/v1/sandboxes/auth-plugin",
            Some(&json!({
                "bootstrap_method": "cached_rootfs",
                "suite": "bookworm"
            })),
        )
        .expect("ensure sandbox");
    client
        .put(
            "/v1/sandboxes/auth-plugin/workspaces/vault",
            Some(&json!({
                "start": true,
                "auth": ["github"]
            })),
        )
        .expect("ensure authenticated workspace");

    let first = exec_token(&client);
    assert!(first.contains("[REDACTED]"), "{first}");
    assert!(!first.contains("auth-secret-one"), "{first}");
    let first_calls = read_lines(&calls_file);
    assert!(first_calls >= 1);

    fs::write(&token_file, "auth-secret-two").expect("rotate token");
    thread::sleep(Duration::from_millis(1500));
    let second = exec_token(&client);
    assert!(second.contains("[REDACTED]"), "{second}");
    assert!(!second.contains("auth-secret-two"), "{second}");
    assert!(
        read_lines(&calls_file) > first_calls,
        "the auth token must refresh"
    );
    assert_eq!(
        read_lines(&data_dir.join("starts")),
        1,
        "the plugin must stay resident"
    );

    let output = daemon.cli(&["plugin", "logs", "auth-live"]);
    assert!(output.status.success(), "{output:?}");

    client
        .delete("/v1/sandboxes/auth-plugin")
        .expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(socket_dir);
}

fn exec_token(client: &Client) -> String {
    let result = client
        .post(
            "/v1/sandboxes/auth-plugin/workspaces/vault/exec",
            Some(&json!({
                "argv": ["/bin/sh", "-lc", "printf %s \"$GITHUB_TOKEN\""],
                "cwd": "/home"
            })),
        )
        .expect("exec");
    let raw = result["stdout_base64"].as_str().expect("stdout base64");
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .expect("decode"),
    )
    .expect("utf8")
}

fn read_lines(path: &std::path::Path) -> usize {
    fs::read_to_string(path).unwrap_or_default().lines().count()
}
