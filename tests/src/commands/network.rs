use super::offline::{compile_bundle, parse_policy_file, render_decision_text};
use super::policy::{build_rule, parse_duration, render_rule, RuleParts};

use enclave_netpolicy::decide::{request_ctx, Tier, Verdict};

const POLICY_TOML: &str = r#"
mode = "enforce"
default = "deny"
enforcement = "sni"

[[rule]]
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
    let (from_toml, toml_provenance) = parse_policy_file(&toml).expect("parse TOML policy");
    let (from_json, json_provenance) = parse_policy_file(&json).expect("parse JSON policy");
    assert_eq!(from_toml.layers.len(), 1);
    assert_eq!(from_json.layers.len(), 1);
    assert!(toml_provenance.is_none());
    assert!(json_provenance.is_none());
    assert!(parse_policy_file(&dir.join("missing.toml")).is_err());
    let yaml = write_policy(&dir, "policy.yaml", "mode: enforce\n");
    assert!(parse_policy_file(&yaml).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn request_targets_infer_tier_and_shape() {
    let url = request_ctx(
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

    let name = request_ctx("Example.COM.", None, None, None, None).expect("name target");
    assert_eq!(name.tier, Tier::T2);
    assert_eq!(name.name.unwrap().as_str(), "example.com");
    assert!(name.url.is_none());

    let ip = request_ctx("192.0.2.1", None, None, None, None).expect("IP target");
    assert_eq!(ip.tier, Tier::T1);
    assert!(ip.name.is_none());

    let forced = request_ctx("example.com", Some("get"), Some(443), None, Some("t4"))
        .expect("explicit tier");
    assert_eq!(forced.tier, Tier::T4);
    assert_eq!(forced.method.as_deref(), Some("GET"));
    assert!(request_ctx("example.com", None, None, None, Some("t9")).is_err());
}

#[test]
fn explain_end_to_end_offline() {
    let dir = temp_dir("explain");
    let path = write_policy(&dir, "policy.toml", POLICY_TOML);
    let (bundle, _) = parse_policy_file(&path).expect("parse");
    let compiled = compile_bundle(bundle).expect("compile");
    let lists = enclave_netpolicy::decide::EmptyLists;
    let ctx = request_ctx("registry.npmjs.org", None, Some(443), None, None).unwrap();
    let decision = enclave_netpolicy::decide::decide(&compiled.policy, &ctx, &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "npm");
    let text = render_decision_text(&decision);
    assert!(text.contains("allow (T2)"));
    assert!(text.contains("rule 'npm'"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn rule_parts(action: &'static str) -> RuleParts {
    RuleParts {
        action,
        id: None,
        domains: Vec::new(),
        urls: Vec::new(),
        cidrs: Vec::new(),
        ports: Vec::new(),
        protocol: None,
        methods: Vec::new(),
        comment: None,
        for_: None,
        labels: Vec::new(),
        enforcement: None,
    }
}

#[test]
fn rule_builder_needs_matchers_and_shapes_the_wire_rule() {
    let error = build_rule(rule_parts("allow")).expect_err("matchers required");
    assert!(
        format!("{error:#}").contains("at least one domain, --url, or --cidr"),
        "{error:#}"
    );

    let rule = build_rule(RuleParts {
        id: Some("npm".to_string()),
        domains: vec!["registry.npmjs.org".to_string()],
        ports: vec![443],
        protocol: Some("tcp".to_string()),
        comment: Some("packages".to_string()),
        ..rule_parts("allow")
    })
    .expect("rule");
    assert_eq!(rule["id"], "npm");
    assert_eq!(rule["action"], "allow");
    assert_eq!(rule["domains"], serde_json::json!(["registry.npmjs.org"]));
    assert_eq!(rule["ports"], serde_json::json!([443]));
    assert_eq!(rule["protocol"], "tcp");
    assert_eq!(rule["comment"], "packages");
    assert!(rule["expires_at"].is_null());

    let rule = build_rule(RuleParts {
        urls: vec!["https://github.com/ayomidelog/**".to_string()],
        methods: vec!["GET".to_string()],
        for_: Some("15m".to_string()),
        cidrs: vec!["10.20.0.0/16".to_string()],
        labels: vec!["team=core".to_string()],
        enforcement: Some("sni".to_string()),
        ..rule_parts("allow")
    })
    .expect("url rule");
    assert_eq!(
        rule["urls"],
        serde_json::json!(["https://github.com/ayomidelog/**"])
    );
    assert_eq!(rule["methods"], serde_json::json!(["GET"]));
    assert_eq!(rule["cidrs"], serde_json::json!(["10.20.0.0/16"]));
    assert_eq!(rule["labels"], serde_json::json!({"team": "core"}));
    assert_eq!(rule["enforcement"], serde_json::json!("sni"));
    let expires = rule["expires_at"].as_str().expect("expiry stamped");
    let parsed = chrono::DateTime::parse_from_rfc3339(expires).expect("rfc3339");
    let skew = parsed.timestamp() - chrono::Utc::now().timestamp();
    assert!((840..=960).contains(&skew), "expiry is ~15m out: {expires}");

    let error = build_rule(RuleParts {
        domains: vec!["example.com".to_string()],
        labels: vec!["no-equals".to_string()],
        ..rule_parts("allow")
    })
    .expect_err("bad label refuses");
    assert!(format!("{error:#}").contains("key=value"), "{error:#}");
}

#[test]
fn durations_parse_units_and_reject_garbage() {
    assert_eq!(parse_duration("30s").expect("s"), 30);
    assert_eq!(parse_duration("15m").expect("m"), 900);
    assert_eq!(parse_duration("1h").expect("h"), 3600);
    assert_eq!(parse_duration("2d").expect("d"), 172_800);
    assert!(parse_duration("15").is_err());
    assert!(parse_duration("xm").is_err());
    assert!(parse_duration("1w").is_err());
    assert!(parse_duration("").is_err());
}

#[test]
fn rule_rendering_lists_matchers_compactly() {
    let rendered = render_rule(&serde_json::json!({
        "id": "web",
        "action": "allow",
        "domains": ["a.example", "b.example"],
        "urls": [],
        "cidrs": ["10.0.0.0/8"],
        "ports": [443],
    }));
    assert_eq!(
        rendered,
        "web allow domains=[a.example,b.example] cidrs=[10.0.0.0/8] ports=[443]"
    );
    let bare = render_rule(&serde_json::json!({"id": "x", "action": "deny"}));
    assert_eq!(bare, "x deny");
}
