use std::fs;
use std::path::Path;

use super::*;
use crate::plugin::auth as auth_hook;

fn auth_plugin(state: &Path) -> PluginView {
    let directory = state.join("plugins/auth-test");
    fs::create_dir_all(&directory).expect("plugin dir");
    let data = state.join("plugin-data/auth-test");
    let token = directory.join("token.txt");
    fs::write(&token, "auth-token-1").expect("token");
    let script = directory.join("auth.sh");
    write_script(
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
      printf '{"jsonrpc":"2.0","id":1,"result":{"token":"%s","expires_in_secs":3600}}\n' "$value"
      ;;
  esac
done
"#,
    );
    write_manifest(
        &directory.join("plugin.toml"),
        &format!(
            "[plugin]\nname = \"auth-test\"\nkind = \"auth\"\nmode = \"long_lived\"\nproviders = [\"github\"]\ncommand = \"/bin/sh\"\nargs = [\"{}\", \"{}\", \"{}\"]\ntimeout_secs = 5\n\n[plugin.permissions]\nnetwork = true\nmax_processes = 256\nsecrets_read = [\"github\"]\n",
            script.display(),
            data.display(),
            token.display()
        ),
    );
    let plugins = list(state).expect("plugins");
    plugins
        .into_iter()
        .find(|plugin| plugin.name == "auth-test")
        .expect("auth plugin")
}

#[test]
fn auth_plugins_provide_cached_tokens_and_redact_them() {
    let state = temp_state("auth-provider");
    let plugin = auth_plugin(&state);
    assert!(plugin.enabled);
    assert_eq!(plugin.providers, vec!["github"]);
    assert!(auth_hook::permission_granted(&plugin, "github"));
    let mut denied = plugin.clone();
    denied.permissions.secrets_read.clear();
    assert!(!auth_hook::permission_granted(&denied, "github"));

    auth_hook::clear_cache();
    let tokens = auth_hook::tokens(&state, None, &["github".to_string()]);
    assert_eq!(
        tokens.get("github").map(String::as_str),
        Some("auth-token-1")
    );
    let starts = fs::read_to_string(state.join("plugin-data/auth-test/starts")).expect("starts");
    assert_eq!(starts.lines().count(), 1);

    let cached = auth_hook::tokens(&state, None, &["github".to_string()]);
    assert_eq!(
        cached.get("github").map(String::as_str),
        Some("auth-token-1")
    );
    let starts = fs::read_to_string(state.join("plugin-data/auth-test/starts")).expect("starts");
    assert_eq!(
        starts.lines().count(),
        1,
        "a cached token must not start the plugin again"
    );

    let credentials = crate::auth::AuthManager::new(&state).resolve_workspace_credentials(
        None,
        &["github".to_string()],
        &[],
    );
    assert_eq!(credentials.len(), 1);
    assert_eq!(
        crate::auth::scrub_secrets("before auth-token-1 after", &[credentials[0].token.clone()]),
        "before [REDACTED] after"
    );
    auth_hook::clear_cache();
    let _ = fs::remove_dir_all(state);
}

#[test]
fn auth_plugins_require_a_handshake_mode_and_secret_permission() {
    let state = temp_state("auth-provider-invalid");
    let directory = state.join("plugins/auth-invalid");
    fs::create_dir_all(&directory).expect("plugin dir");
    let manifest = directory.join("plugin.toml");
    for body in [
        "[plugin]\nname = \"auth-invalid\"\nkind = \"auth\"\nproviders = [\"github\"]\ncommand = \"/bin/sh\"\ntimeout_secs = 5\n",
        "[plugin]\nname = \"auth-invalid\"\nkind = \"auth\"\nmode = \"long_lived\"\nproviders = [\"github\"]\ncommand = \"/bin/sh\"\ntimeout_secs = 5\n",
        "[plugin]\nname = \"auth-invalid\"\nkind = \"auth\"\nmode = \"long_lived\"\nproviders = [\"unknown\"]\ncommand = \"/bin/sh\"\ntimeout_secs = 5\n\n[plugin.permissions]\nsecrets_read = [\"unknown\"]\n",
    ] {
        write_manifest(&manifest, body);
        assert!(validate_path(&manifest).is_err(), "{body}");
    }
    let _ = fs::remove_dir_all(state);
}

#[test]
fn custom_providers_need_an_env_mapping_and_no_builtin_shadow() {
    let state = temp_state("auth-provider-env");
    let directory = state.join("plugins/auth-env");
    fs::create_dir_all(&directory).expect("plugin dir");
    let manifest = directory.join("plugin.toml");
    let base = "[plugin]\nname = \"auth-env\"\nkind = \"auth\"\nmode = \"long_lived\"\ncommand = \"/bin/sh\"\ntimeout_secs = 5\n";
    let valid = format!(
        "{base}providers = [\"vault\"]\n[plugin.provider_env]\nvault = \"VAULT_TOKEN\"\n\n[plugin.permissions]\nsecrets_read = [\"vault\"]\n"
    );
    write_manifest(&manifest, &valid);
    let plugin = validate_path(&manifest).expect("custom provider validates");
    assert_eq!(
        plugin.provider_env.get("vault").map(String::as_str),
        Some("VAULT_TOKEN")
    );
    for (label, body) in [
        (
            "shadow",
            format!(
                "{base}providers = [\"github\"]\n[plugin.provider_env]\ngithub = \"OTHER_TOKEN\"\n\n[plugin.permissions]\nsecrets_read = [\"github\"]\n"
            ),
        ),
        (
            "bad-var",
            format!(
                "{base}providers = [\"vault\"]\n[plugin.provider_env]\nvault = \"not-a-var\"\n\n[plugin.permissions]\nsecrets_read = [\"vault\"]\n"
            ),
        ),
        (
            "undeclared",
            format!(
                "{base}providers = [\"github\"]\n[plugin.provider_env]\nvault = \"VAULT_TOKEN\"\n\n[plugin.permissions]\nsecrets_read = [\"github\"]\n"
            ),
        ),
    ] {
        write_manifest(&manifest, &body);
        assert!(validate_path(&manifest).is_err(), "{label}");
    }
    let _ = fs::remove_dir_all(state);
}

#[test]
fn unpermitted_plugin_calls_are_denied_and_audited() {
    let state = temp_state("auth-denial");
    let plugin = auth_plugin(&state);
    assert!(auth_hook::permission_granted(&plugin, "github"));
    crate::auth::AuthManager::new(&state).audit_plugin_denial(None, "github", &plugin.name);
    let log = fs::read_to_string(state.join("auth/audit.log")).expect("audit log");
    assert!(log.contains("\"action\":\"deny\""), "{log}");
    assert!(log.contains("auth-test"), "{log}");
    let _ = fs::remove_dir_all(state);
}
