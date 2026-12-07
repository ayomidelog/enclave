use super::*;

#[test]
fn profile_save_use_round_trips_validated_bundles() {
    let (state, workspace_path) = fixture_state("profiles", "10.200.9.61");
    // CIDR-only: `use` applies, and domains need the nft backend this
    // host may lack.
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &[], &["10.20.0.0/16"])],
    );
    let saved =
        save_netpolicy_profile(&state, "sb", "ws", "install", bundle).expect("saves valid profile");
    assert_eq!(saved["profile"], serde_json::json!("install"));
    let bad = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["sub*.example.com"], &[])],
    );
    save_netpolicy_profile(&state, "sb", "ws", "broken", bad).expect_err("invalid refuses");
    let missing =
        use_netpolicy_profile(&state, "sb", "ws", "nope").expect_err("unknown profile 404s");
    assert!(matches!(
        crate::error::code_of(&missing),
        crate::error::ErrorCode::NotFound
    ));
    let report = use_netpolicy_profile(&state, "sb", "ws", "install").expect("uses profile");
    assert_eq!(report["profile"], serde_json::json!("install"));
    assert_eq!(report["generation"], serde_json::json!(1));
    let doc = crate::network::policy_doc::read_doc(&workspace_path)
        .expect("reads")
        .expect("doc stored");
    assert_eq!(doc.generation, 1);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn validate_candidate_reports_without_storing() {
    let (state, workspace_path) = fixture_state("validate-cand", "10.200.9.62");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    let report = validate_netpolicy_candidate(&state, "sb", "ws", bundle).expect("validates");
    assert_eq!(report["valid"], serde_json::json!(true));
    assert_eq!(report["workspace"], serde_json::json!("ws"));
    let bad = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["sub*.example.com"], &[])],
    );
    let report = validate_netpolicy_candidate(&state, "sb", "ws", bad).expect("reports");
    assert_eq!(report["valid"], serde_json::json!(false));
    assert!(
        crate::network::policy_doc::read_doc(&workspace_path)
            .expect("reads")
            .is_none(),
        "validate stores nothing"
    );
    let mut layered = raw_bundle(DefaultAction::Deny, Vec::new());
    layered.layers.insert(
        Layer::System,
        RawLayerDocument {
            default: None,
            rules: Vec::new(),
            lists: Vec::new(),
            profiles: Vec::new(),
            ceiling: None,
            ingress: RawIngressPolicy::default(),
        },
    );
    let error = validate_netpolicy_candidate(&state, "sb", "ws", layered)
        .expect_err("system layer refused");
    assert!(matches!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::NetworkPolicyInvalid
    ));
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn explain_runs_the_stored_policy_with_real_lists() {
    use enclave_netpolicy::lists::ListFormat;
    let (state, workspace_path) = fixture_state("explain-live", "10.200.9.63");
    let error = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "example.com",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect_err("missing doc errors");
    assert!(matches!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::NetworkPolicyInvalid
    ));
    crate::network::lists::compile_version(
        &state,
        "allowlist",
        ListFormat::Plain,
        "listed.test\n",
        false,
    )
    .expect("compiles list");
    crate::network::lists::set_channel(&state, "allowlist", "stable", "1").expect("channel");
    let mut bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    bundle
        .layers
        .get_mut(&Layer::Workspace)
        .expect("layer")
        .lists = vec![enclave_netpolicy::policy::RawListReference {
        reference: "allowlist@stable".to_string(),
        action: Action::Allow,
        exceptions: Vec::new(),
        categories: Vec::new(),
    }];
    crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
    .expect("stores doc");
    let allowed = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "listed.test",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect("explains");
    assert_eq!(allowed["decision"]["verdict"], serde_json::json!("allow"));
    assert_eq!(allowed["generation"], serde_json::json!(1));
    let denied = explain_netpolicy_request(
        &state,
        "sb",
        "ws",
        &ExplainRequest {
            target: "other.test",
            method: None,
            port: None,
            ip: None,
            tier: None,
        },
    )
    .expect("explains");
    assert_eq!(denied["decision"]["verdict"], serde_json::json!("deny"));
    let _ = std::fs::remove_dir_all(&state);
    let _ = workspace_path;
}
