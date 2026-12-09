use super::*;

#[test]
fn rule_add_appends_and_duplicate_ids_refuse() {
    let (state, workspace_path) = fixture_state("rule-add", "10.200.9.61");
    let bundle = raw_bundle(DefaultAction::Deny, Vec::new());
    set_netpolicy_doc(&state, "sb", "ws", bundle, None).expect("set");
    let report = add_netpolicy_rule(
        &state,
        "sb",
        "ws",
        allow_rule("web", &[], &["10.20.0.0/16"]),
    )
    .expect("add");
    assert_eq!(report["generation"], 2);
    let rules = stored_rules(&workspace_path);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id.as_deref(), Some("web"));

    let error = add_netpolicy_rule(
        &state,
        "sb",
        "ws",
        allow_rule("web", &[], &["10.21.0.0/16"]),
    )
    .expect_err("duplicate id");
    assert!(format!("{error:#}").contains("already exists"), "{error:#}");
    assert_eq!(stored_rules(&workspace_path).len(), 1);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn rule_add_without_an_id_generates_a_stable_one() {
    let (state, workspace_path) = fixture_state("rule-genid", "10.200.9.62");
    set_netpolicy_doc(
        &state,
        "sb",
        "ws",
        raw_bundle(DefaultAction::Deny, Vec::new()),
        None,
    )
    .expect("set");
    let mut rule = allow_rule("ignored", &[], &["10.22.0.0/16"]);
    rule.id = None;
    add_netpolicy_rule(&state, "sb", "ws", rule.clone()).expect("add");
    let rules = stored_rules(&workspace_path);
    assert_eq!(rules.len(), 1);
    let generated = rules[0].id.clone().expect("generated id");
    assert!(generated.starts_with("rule-"), "{generated}");

    // A retried add offers the same id and refuses instead of duplicating.
    let error = add_netpolicy_rule(&state, "sb", "ws", rule).expect_err("retry");
    assert!(format!("{error:#}").contains(&generated), "{error:#}");
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn rule_remove_drops_by_id_and_unknown_ids_refuse() {
    let (state, workspace_path) = fixture_state("rule-rm", "10.200.9.63");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![
            allow_rule("a", &[], &["10.23.0.0/16"]),
            allow_rule("b", &[], &["10.24.0.0/16"]),
        ],
    );
    set_netpolicy_doc(&state, "sb", "ws", bundle, None).expect("set");
    let report = remove_netpolicy_rule(&state, "sb", "ws", "a").expect("remove");
    assert_eq!(report["generation"], 2);
    let rules = stored_rules(&workspace_path);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id.as_deref(), Some("b"));

    let error = remove_netpolicy_rule(&state, "sb", "ws", "missing").expect_err("unknown id");
    assert!(format!("{error:#}").contains("does not exist"), "{error:#}");
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn mode_switch_rewrites_the_bundle_mode() {
    let (state, workspace_path) = fixture_state("mode", "10.200.9.64");
    set_netpolicy_doc(
        &state,
        "sb",
        "ws",
        raw_bundle(DefaultAction::Deny, Vec::new()),
        None,
    )
    .expect("set");
    let report = set_netpolicy_mode(&state, "sb", "ws", Mode::Monitor).expect("mode");
    assert_eq!(report["generation"], 2);
    let doc = crate::network::policy_doc::read_doc(&workspace_path)
        .expect("read")
        .expect("doc");
    assert_eq!(doc.bundle.mode, Mode::Monitor);
    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn mutations_require_a_document_and_keep_provenance() {
    let (state, _) = fixture_state("nodoc", "10.200.9.65");
    let error = add_netpolicy_rule(&state, "sb", "ws", allow_rule("a", &[], &["10.23.0.0/16"]))
        .expect_err("no doc");
    assert!(
        format!("{error:#}").contains("has no new-model network policy"),
        "{error:#}"
    );
    let error = remove_netpolicy_rule(&state, "sb", "ws", "a").expect_err("no doc");
    assert!(
        format!("{error:#}").contains("has no new-model network policy"),
        "{error:#}"
    );
    let error = set_netpolicy_mode(&state, "sb", "ws", Mode::Learn).expect_err("no doc");
    assert!(
        format!("{error:#}").contains("has no new-model network policy"),
        "{error:#}"
    );

    let (state, workspace_path) = fixture_state("prov", "10.200.9.66");
    let preset = crate::network::policy_doc::PresetRef {
        name: "git-hosts".to_string(),
        version: 1,
    };
    set_netpolicy_doc(
        &state,
        "sb",
        "ws",
        raw_bundle(DefaultAction::Deny, Vec::new()),
        Some(preset.clone()),
    )
    .expect("set");
    add_netpolicy_rule(
        &state,
        "sb",
        "ws",
        allow_rule("extra", &[], &["10.25.0.0/16"]),
    )
    .expect("add");
    let doc = crate::network::policy_doc::read_doc(&workspace_path)
        .expect("read")
        .expect("doc");
    assert_eq!(doc.preset, Some(preset));
    let _ = std::fs::remove_dir_all(state);
}
