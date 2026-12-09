use super::*;

#[test]
fn validate_accepts_a_sound_policy() {
    let response = validate(&std::env::temp_dir(), &wrapped_policy()).expect("validate succeeds");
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
    let response = validate(&std::env::temp_dir(), &policy_value()).expect("bare bundle validates");
    assert_eq!(response["valid"], json!(true));
}

#[test]
fn validate_reports_a_broken_policy_instead_of_erroring() {
    let mut policy = policy_value();
    policy["layers"]["workspace"]["rules"][0]["domains"] = json!(["sub*.example.com"]);
    let response =
        validate(&std::env::temp_dir(), &json!({ "policy": policy })).expect("validate reports");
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
    let response = validate(
        &std::env::temp_dir(),
        &json!({ "policy": { "mode": "enforce" } }),
    )
    .expect("validate reports");
    assert_eq!(response["valid"], json!(false));
    assert_eq!(response["diagnostics"][0]["code"], json!("policy_parse"));
}

#[test]
fn validate_rejects_a_non_object_body() {
    let error =
        validate(&std::env::temp_dir(), &json!("just a string")).expect_err("string body rejected");
    assert_eq!(error.code, ErrorCode::InvalidArgument);
}

#[test]
fn failure_digests_are_stable() {
    let body = json!({ "policy": { "mode": "enforce" } });
    let first = validate(&std::env::temp_dir(), &body).expect("first")["policy_digest"].clone();
    let second = validate(&std::env::temp_dir(), &body).expect("second")["policy_digest"].clone();
    assert_eq!(first, second);
}

#[test]
fn validate_merges_the_stored_system_layer_like_apply() {
    use enclave_netpolicy::policy::RawLayerDocument;
    let dir = std::env::temp_dir().join(format!("enclave-validate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Without governance the wide rule validates; with a stored
    // ceiling it reports the breach with details, as apply would.
    let wide = json!({
        "layers": {
            "workspace": {
                "default": "deny",
                "rules": [{"id": "wide", "action": "allow", "domains": ["**.other.org"]}],
            },
        },
        "mode": "enforce",
        "enforcement": "sni",
    });
    let response = validate(&dir, &json!({ "policy": wide })).expect("bare bundle validates");
    assert_eq!(response["valid"], json!(true));
    let layer: RawLayerDocument = serde_json::from_value(json!({
        "ceiling": {"domains": ["**.example.com"]},
    }))
    .expect("ceiling layer parses");
    crate::network::layers::store_system(&dir, layer).expect("stores system layer");
    let response = validate(&dir, &json!({ "policy": wide })).expect("breach reports");
    assert_eq!(response["valid"], json!(false));
    assert_eq!(
        response["details"]["exceeds_ceiling"],
        json!({"layer": "workspace", "rule": "wide", "ceiling": "system"})
    );
    let narrow = json!({
        "layers": {
            "workspace": {
                "default": "deny",
                "rules": [{"id": "narrow", "action": "allow", "domains": ["a.example.com"]}],
            },
        },
        "mode": "enforce",
        "enforcement": "sni",
    });
    let response = validate(&dir, &json!({ "policy": narrow })).expect("fitting validates");
    assert_eq!(response["valid"], json!(true));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validate_rejects_unresolvable_list_pins_like_apply() {
    let dir = std::env::temp_dir().join(format!("enclave-validate-lists-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let policy = json!({
        "layers": {
            "workspace": {
                "default": "deny",
                "rules": [],
                "lists": [{"reference": "no-such-list@stable", "action": "deny"}],
            },
        },
        "mode": "enforce",
        "enforcement": "sni",
    });
    let response = validate(&dir, &json!({ "policy": policy })).expect("pin failure reports");
    assert_eq!(response["valid"], json!(false));
    let _ = std::fs::remove_dir_all(&dir);
}
