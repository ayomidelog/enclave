use super::*;

const POLICY: &str = r#"{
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

fn policy_value() -> Value {
    serde_json::from_str(POLICY).expect("fixture policy parses")
}

fn wrapped_policy() -> Value {
    json!({ "policy": policy_value() })
}

#[test]
fn validate_accepts_a_sound_policy() {
    let response = validate(&wrapped_policy()).expect("validate succeeds");
    assert_eq!(response["valid"], json!(true));
    assert_eq!(
        response["policy_digest"].as_str().expect("digest").len(),
        64
    );
    assert_eq!(
        response["report"]["rules"].as_array().expect("rules").len(),
        1
    );
    assert_eq!(response["report"]["rules"][0]["id"], json!("npm"));
}

#[test]
fn validate_accepts_a_bare_bundle() {
    let response = validate(&policy_value()).expect("bare bundle validates");
    assert_eq!(response["valid"], json!(true));
}

#[test]
fn validate_reports_a_broken_policy_instead_of_erroring() {
    let mut policy = policy_value();
    policy["layers"]["workspace"]["rules"][0]["domains"] = json!(["sub*.example.com"]);
    let response = validate(&json!({ "policy": policy })).expect("validate reports");
    assert_eq!(response["valid"], json!(false));
    assert!(response["report"].is_null());
    let diagnostics = response["diagnostics"].as_array().expect("diagnostics");
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["severity"], json!("error"));
    assert_eq!(diagnostics[0]["code"], json!("policy_invalid"));
    assert_eq!(
        response["policy_digest"].as_str().expect("digest").len(),
        64
    );
}

#[test]
fn validate_reports_an_unparseable_policy() {
    let response = validate(&json!({ "policy": { "mode": "enforce" } })).expect("validate reports");
    assert_eq!(response["valid"], json!(false));
    assert_eq!(response["diagnostics"][0]["code"], json!("policy_parse"));
}

#[test]
fn validate_rejects_a_non_object_body() {
    let error = validate(&json!("just a string")).expect_err("string body rejected");
    assert_eq!(error.code, ErrorCode::InvalidArgument);
}

#[test]
fn failure_digests_are_stable() {
    let body = json!({ "policy": { "mode": "enforce" } });
    let first = validate(&body).expect("first")["policy_digest"].clone();
    let second = validate(&body).expect("second")["policy_digest"].clone();
    assert_eq!(first, second);
}

#[test]
fn explain_allows_a_listed_domain() {
    let response = explain(&json!({
        "policy": policy_value(),
        "target": "registry.npmjs.org",
        "port": 443,
    }))
    .expect("explain succeeds");
    assert_eq!(response["decision"]["verdict"], json!("allow"));
    assert_eq!(response["decision"]["tier"], json!("T2"));
    assert_eq!(response["decision"]["terminal"]["rule_id"], json!("npm"));
    assert_eq!(
        response["policy_digest"].as_str().expect("digest").len(),
        64
    );
}

#[test]
fn explain_denies_through_the_default() {
    let response = explain(&json!({
        "policy": policy_value(),
        "target": "evil.example.com",
        "port": 443,
    }))
    .expect("explain succeeds");
    assert_eq!(response["decision"]["verdict"], json!("deny"));
    assert_eq!(
        response["decision"]["terminal"]["rule_id"],
        json!("default")
    );
}

#[test]
fn explain_matches_validate_on_policy_digest() {
    let validated = validate(&wrapped_policy()).expect("validate");
    let explained = explain(&json!({
        "policy": policy_value(),
        "target": "registry.npmjs.org",
    }))
    .expect("explain");
    assert_eq!(validated["policy_digest"], explained["policy_digest"]);
}

#[test]
fn explain_rejects_an_invalid_policy() {
    let mut policy = policy_value();
    policy["layers"]["workspace"]["rules"][0]["domains"] = json!(["sub*.example.com"]);
    let error = explain(&json!({ "policy": policy, "target": "example.com" }))
        .expect_err("invalid policy rejected");
    assert_eq!(error.code, ErrorCode::NetworkPolicyInvalid);
}

#[test]
fn explain_reports_ceiling_breaches_in_details() {
    let policy: Value = serde_json::from_str(
        r#"{
      "layers": {
        "system": {"ceiling": {"domains": ["**.example.com"]}},
        "workspace": {
          "default": "deny",
          "rules": [{"id": "wide", "action": "allow", "domains": ["**.other.org"]}]
        }
      },
      "mode": "enforce",
      "enforcement": "sni"
    }"#,
    )
    .expect("ceiling policy parses");
    let error = explain(&json!({ "policy": policy, "target": "x.other.org" }))
        .expect_err("ceiling breach rejected");
    assert_eq!(error.code, ErrorCode::NetworkPolicyInvalid);
    assert_eq!(
        error.details["exceeds_ceiling"],
        json!({"layer": "workspace", "rule": "wide", "ceiling": "system"})
    );
}

#[test]
fn explain_validates_request_fields() {
    let missing_target = explain(&wrapped_policy()).expect_err("target required");
    assert_eq!(missing_target.code, ErrorCode::InvalidArgument);

    let bad_tier = explain(&json!({
        "policy": policy_value(),
        "target": "example.com",
        "tier": "t9",
    }))
    .expect_err("tier validated");
    assert_eq!(bad_tier.code, ErrorCode::InvalidArgument);

    let bad_port = explain(&json!({
        "policy": policy_value(),
        "target": "example.com",
        "port": 70_000,
    }))
    .expect_err("port validated");
    assert_eq!(bad_port.code, ErrorCode::InvalidArgument);

    let bad_ip = explain(&json!({
        "policy": policy_value(),
        "target": "example.com",
        "ip": "not-an-ip",
    }))
    .expect_err("ip validated");
    assert_eq!(bad_ip.code, ErrorCode::InvalidArgument);

    let bad_target = explain(&json!({
        "policy": policy_value(),
        "target": "https://",
    }))
    .expect_err("target validated");
    assert_eq!(bad_target.code, ErrorCode::InvalidArgument);
}

#[test]
fn explain_evaluates_url_targets_at_t4() {
    let policy: Value = serde_json::from_str(
        r#"{
      "layers": {
        "workspace": {
          "default": "deny",
          "rules": [{
            "id": "gh-org",
            "action": "allow",
            "urls": ["https://github.com/ayomidelog/**"],
            "methods": ["GET"]
          }]
        }
      },
      "mode": "enforce",
      "enforcement": "sni"
    }"#,
    )
    .expect("URL policy parses");
    let allowed = explain(&json!({
        "policy": policy.clone(),
        "target": "https://github.com/ayomidelog/enclave",
        "method": "GET",
    }))
    .expect("explain succeeds");
    assert_eq!(allowed["decision"]["verdict"], json!("allow"));
    assert_eq!(allowed["decision"]["tier"], json!("T4"));

    let denied = explain(&json!({
        "policy": policy,
        "target": "https://github.com/someone-else/repo",
        "method": "GET",
    }))
    .expect("explain succeeds");
    assert_eq!(denied["decision"]["verdict"], json!("deny"));
}
