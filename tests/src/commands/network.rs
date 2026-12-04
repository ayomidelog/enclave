use super::*;

use enclave_netpolicy::decide::{Tier, Verdict};

const POLICY_TOML: &str = r#"
mode = "enforce"
enforcement = "sni"

[layers.workspace]
default = "deny"

[[layers.workspace.rules]]
id = "npm"
action = "allow"
domains = ["registry.npmjs.org"]
ports = [443]
"#;

const POLICY_JSON: &str = r#"{
  "layers": {
    "workspace": {
      "default": "deny",
      "rules": [
        {"id": "npm", "action": "allow", "domains": ["registry.npmjs.org"], "ports": [443]}
      ]
    }
  },
  "mode": "enforce",
  "enforcement": "sni"
}"#;

fn write_policy(dir: &std::path::Path, name: &str, content: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, content).expect("write policy fixture");
    path
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "enclave-test-network-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn policy_files_parse_from_toml_and_json() {
    let dir = temp_dir("parse");
    let toml = write_policy(&dir, "policy.toml", POLICY_TOML);
    let json = write_policy(&dir, "policy.json", POLICY_JSON);
    let from_toml = parse_policy_file(&toml).expect("parse TOML policy");
    let from_json = parse_policy_file(&json).expect("parse JSON policy");
    assert_eq!(from_toml.layers.len(), 1);
    assert_eq!(from_json.layers.len(), 1);
    assert!(parse_policy_file(&dir.join("missing.toml")).is_err());
    let yaml = write_policy(&dir, "policy.yaml", "mode: enforce\n");
    assert!(parse_policy_file(&yaml).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn request_targets_infer_tier_and_shape() {
    let url = build_request_ctx(
        "https://github.com/ayomidelog/enclave",
        None,
        None,
        None,
        None,
    )
    .expect("URL target");
    assert_eq!(url.tier, Tier::T4);
    assert!(url.url.is_some());
    assert_eq!(url.name.unwrap().as_str(), "github.com");

    let name = build_request_ctx("Example.COM.", None, None, None, None).expect("name target");
    assert_eq!(name.tier, Tier::T2);
    assert_eq!(name.name.unwrap().as_str(), "example.com");
    assert!(name.url.is_none());

    let ip = build_request_ctx("192.0.2.1", None, None, None, None).expect("IP target");
    assert_eq!(ip.tier, Tier::T1);
    assert!(ip.name.is_none());

    let forced = build_request_ctx("example.com", Some("get"), Some(443), None, Some("t4"))
        .expect("explicit tier");
    assert_eq!(forced.tier, Tier::T4);
    assert_eq!(forced.method.as_deref(), Some("GET"));
    assert!(build_request_ctx("example.com", None, None, None, Some("t9")).is_err());
}

#[test]
fn explain_end_to_end_offline() {
    let dir = temp_dir("explain");
    let path = write_policy(&dir, "policy.toml", POLICY_TOML);
    let bundle = parse_policy_file(&path).expect("parse");
    let compiled = compile_bundle(bundle).expect("compile");
    let lists = enclave_netpolicy::decide::EmptyLists;
    let ctx = build_request_ctx("registry.npmjs.org", None, Some(443), None, None).unwrap();
    let decision = enclave_netpolicy::decide::decide(&compiled.policy, &ctx, &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "npm");
    let text = render_decision_text(&decision);
    assert!(text.contains("allow (T2)"));
    assert!(text.contains("rule 'npm'"));
    let _ = std::fs::remove_dir_all(&dir);
}
