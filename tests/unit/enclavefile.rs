use std::fs;

use enclave::enclavefile::{
    diagnostics, find_enclavefile, parse_enclavefile, scaffold_enclavefile, ENCLAVEFILE_NAME,
};

#[test]
fn parse_minimal_enclavefile() {
    let content = r#"
[sandbox]
name = "devbox"
suite = "bookworm"
"#;
    let ef = parse_enclavefile(content).unwrap();
    assert_eq!(ef.sandbox.name, "devbox");
    assert_eq!(ef.sandbox.suite, "bookworm");
    assert!(ef.sandbox.setup.is_empty());
    assert!(ef.workspace.is_empty());
}

#[test]
fn parse_full_enclavefile() {
    let content = r#"
[sandbox]
name = "devbox"
suite = "bookworm"
memory_mb = 4096
cpu_percent = 50
max_procs = 512

setup = [
  "apt install -y nodejs python3 cargo",
  "npm install -g typescript",
  "pip install flask numpy",
]

[workspace.api]
name = "api"
run = "node server.js"
path = "/tmp/project-api"
cpu_seconds = 60
cpu_percent = 25
memory_mb = 2048
max_procs = 256
max_open_files = 65535
ports = ["127.0.0.1:3001:3000/tcp"]

[workspace.builder]
name = "builder"
run = "cargo build --release"
clear_tmp_on_restart = true

[workspace.shell]
name = "shell"
"#;
    let ef = parse_enclavefile(content).unwrap();
    assert_eq!(ef.sandbox.name, "devbox");
    assert_eq!(ef.sandbox.suite, "bookworm");
    assert_eq!(ef.sandbox.memory_mb, Some(4096));
    assert_eq!(ef.sandbox.cpu_percent, Some(50.0));
    assert_eq!(ef.sandbox.max_procs, Some(512));
    assert_eq!(ef.sandbox.setup.len(), 3);
    assert_eq!(ef.workspace.len(), 3);

    let api = &ef.workspace["api"];
    assert_eq!(api.name, "api");
    assert_eq!(api.run.as_deref(), Some("node server.js"));
    assert_eq!(api.path.as_deref(), Some("/tmp/project-api"));
    assert_eq!(api.cpu_seconds, Some(60));
    assert_eq!(api.cpu_percent, Some(25.0));
    assert_eq!(api.memory_mb, Some(2048));
    assert_eq!(api.max_procs, Some(256));
    assert_eq!(api.max_open_files, Some(65535));
    assert_eq!(api.ports, vec!["127.0.0.1:3001:3000/tcp"]);
    assert!(api.auth.is_empty());

    let builder = &ef.workspace["builder"];
    assert_eq!(builder.name, "builder");
    assert_eq!(builder.run.as_deref(), Some("cargo build --release"));
    assert!(builder.clear_tmp_on_restart);

    let shell = &ef.workspace["shell"];
    assert_eq!(shell.name, "shell");
    assert!(shell.run.is_none());
    assert!(shell.path.is_none());
    assert!(!shell.clear_tmp_on_restart);
}

#[test]
fn parse_enclavefile_default_suite() {
    let content = r#"
[sandbox]
name = "test"
"#;
    let ef = parse_enclavefile(content).unwrap();
    assert_eq!(ef.sandbox.suite, "bookworm");
}

#[test]
fn parse_enclavefile_rejects_empty_name() {
    let content = r#"
[sandbox]
name = ""
suite = "bookworm"
"#;
    assert!(parse_enclavefile(content).is_err());
}

#[test]
fn parse_enclavefile_rejects_empty_workspace_name() {
    let content = r#"
[sandbox]
name = "devbox"

[workspace.bad]
name = ""
"#;
    assert!(parse_enclavefile(content).is_err());
}

#[test]
fn parse_enclavefile_rejects_empty_workspace_path() {
    let content = r#"
[sandbox]
name = "devbox"

[workspace.bad]
name = "bad"
path = "   "
"#;
    assert!(parse_enclavefile(content).is_err());
}

#[test]
fn scaffold_enclavefile_is_valid_toml() {
    let content = scaffold_enclavefile();
    let ef = parse_enclavefile(&content).unwrap();
    assert_eq!(ef.sandbox.name, "devbox");
}

#[test]
fn parse_enclavefile_rejects_invalid_workspace_ports() {
    let content = r#"
[sandbox]
name = "devbox"

[workspace.web]
name = "web"
ports = ["0.0.0.0:3001:3000/tcp"]
"#;
    let err = parse_enclavefile(content).expect_err("invalid ports should fail");
    assert!(err.to_string().contains("contains invalid port"));
}

#[test]
fn parse_enclavefile_rejects_invalid_cpu_percent() {
    let content = r#"
[sandbox]
name = "devbox"
cpu_percent = 200
"#;
    let err = parse_enclavefile(content).expect_err("invalid cpu percent should fail");
    assert!(err.to_string().contains("cpu_percent"));
}

/// A sandbox may name its own Debian mirror, and the default applies when it does not.
///
/// The config file's `mirror` is a default for `enclave create`'s flag and never
/// reached `enclave up`, so before this field a project that needed a different mirror
/// had no way to say so through the Enclavefile lifecycle at all.
#[test]
fn a_sandbox_may_declare_its_own_mirror() {
    let content = r#"
[sandbox]
name = "devbox"
mirror = "https://mirror.example.org/debian"
"#;
    let ef = parse_enclavefile(content).expect("a declared mirror is accepted");
    assert_eq!(
        ef.sandbox.mirror.as_deref(),
        Some("https://mirror.example.org/debian")
    );

    let without = parse_enclavefile("[sandbox]\nname = \"devbox\"\n").expect("parse");
    assert_eq!(without.sandbox.mirror, None);
}

/// A mirror that could not be bootstrapped from is refused where it is declared.
///
/// The validation is the same one the create path runs, so a bad mirror is a parse
/// error rather than a multi-minute debootstrap that fails at the end.
#[test]
fn parse_enclavefile_rejects_an_unusable_mirror() {
    for mirror in [
        "ftp://mirror.example.org/debian",
        "file:///srv/debian",
        "",
        "https://mirror.example.org/debian mirror",
    ] {
        let content = format!("[sandbox]\nname = \"devbox\"\nmirror = \"{mirror}\"\n");
        let err = parse_enclavefile(&content)
            .err()
            .unwrap_or_else(|| panic!("mirror {mirror:?} must be refused"));
        assert!(
            err.to_string().contains("mirror"),
            "the error must name the mirror for {mirror:?}: {err}"
        );
    }
}

#[test]
fn parse_workspace_network_policy() {
    let content = r#"
[sandbox]
name = "devbox"
suite = "bookworm"

[workspace.api]
name = "api"

[workspace.api.network]
default = "deny"

[[workspace.api.network.egress]]
to = ["1.1.1.1/32"]
ports = [80]
protocol = "tcp"
"#;
    let ef = parse_enclavefile(content).unwrap();
    let section = ef.workspace["api"]
        .network
        .as_ref()
        .expect("network policy");
    let enclave::enclavefile::NetworkSection::Legacy(policy) = section else {
        panic!("legacy section must parse as legacy");
    };
    assert_eq!(policy.default, enclave::workspace::PolicyDefault::Deny);
    assert_eq!(policy.egress.len(), 1);
    assert_eq!(policy.egress[0].ports, vec![80]);
}

#[test]
fn parse_new_model_network_section() {
    let content = r#"
[sandbox]
name = "devbox"
suite = "bookworm"

[workspace.api]
name = "api"

[workspace.api.network]
mode = "enforce"
default = "deny"

[[workspace.api.network.rule]]
id = "npm"
action = "allow"
domains = ["registry.npmjs.org"]
ports = [443]

[workspace.api.network.ingress]
publish = ["127.0.0.1:3001:3000/tcp"]
allow_from = ["127.0.0.1/32"]
"#;
    let ef = parse_enclavefile(content).unwrap();
    let section = ef.workspace["api"]
        .network
        .as_ref()
        .expect("network section");
    let enclave::enclavefile::NetworkSection::New(file) = section else {
        panic!("new-model section must parse as new");
    };
    assert_eq!(file.mode, Some(enclave_netpolicy::policy::Mode::Enforce));
    assert_eq!(file.rule.len(), 1);
    assert_eq!(file.rule[0].id.as_deref(), Some("npm"));
    assert_eq!(file.ingress.allow_from, vec!["127.0.0.1/32"]);
    let wire = section.wire().expect("wire split");
    assert!(
        wire.network.get("mode").is_some(),
        "wire carries the bundle"
    );
    assert!(
        wire.network.get("layers").is_some(),
        "wire carries the bundle"
    );
    assert!(wire.preset.is_none());
    assert_eq!(wire.publish, vec!["127.0.0.1:3001:3000/tcp"]);
}

#[test]
fn new_model_sections_reject_bad_content_and_bad_publish() {
    let bad_rule = r#"
[sandbox]
name = "devbox"

[workspace.api]
name = "api"

[workspace.api.network]
mode = "enforce"
default = "deny"

[[workspace.api.network.rule]]
id = "broken"
action = "allow"
"#;
    let error = parse_enclavefile(bad_rule).expect_err("matcher-less rule");
    assert!(format!("{error:#}").contains("network"), "{error:#}");

    let bad_publish = r#"
[sandbox]
name = "devbox"

[workspace.api]
name = "api"

[workspace.api.network]
mode = "enforce"

[workspace.api.network.ingress]
publish = ["not-a-spec"]
"#;
    let error = parse_enclavefile(bad_publish).expect_err("bad publish");
    assert!(format!("{error:#}").contains("network"), "{error:#}");
}

#[test]
fn reject_invalid_network_policy() {
    let content = r#"
[sandbox]
name = "devbox"
suite = "bookworm"

[workspace.api]
name = "api"

[[workspace.api.network.egress]]
to = ["bad..address"]
"#;
    let error = parse_enclavefile(content).expect_err("invalid target");
    assert!(format!("{error:#}").contains("network"));
}

#[test]
fn diagnostics_include_code_field_and_line() {
    let content = r#"
[sandbox]
name = "devbox"
cpu_percent = 200
"#;
    let diagnostics = diagnostics(content);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "ENCLAVEFILE_SANDBOX_CPU");
    assert_eq!(diagnostics[0].field.as_deref(), Some("sandbox.cpu_percent"));
    assert_eq!(diagnostics[0].line, Some(4));
}

#[test]
fn diagnostics_report_toml_syntax_line() {
    let diagnostics = diagnostics("[sandbox\nname = \"devbox\"\n");
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "ENCLAVEFILE_TOML");
    assert!(diagnostics[0].line.is_some());
}

#[test]
fn find_enclavefile_walks_up_from_a_nested_directory() {
    let root = std::env::temp_dir().join(format!("enclave-enclavefile-{}", uuid::Uuid::new_v4()));
    let nested = root.join("one/two");
    fs::create_dir_all(&nested).expect("nested directory");
    let path = root.join(ENCLAVEFILE_NAME);
    fs::write(&path, scaffold_enclavefile()).expect("enclavefile");
    assert_eq!(find_enclavefile(&nested), Some(path));
    let _ = fs::remove_dir_all(root);
}
