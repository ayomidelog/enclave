use std::fs;
use std::path::PathBuf;

use enclave::policy::{
    add_allow_rule, add_deny_rule, authorize, authorize_scoped, clear_rules, set_default_allow,
};

fn state_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create state dir");
    dir
}

#[test]
fn allow_rule_grants_access() {
    let state = state_dir("enclave-policy-allow");
    set_default_allow(&state, false).expect("set default");
    add_allow_rule(&state, Some(1001), "workspace.exec", Vec::new(), Vec::new())
        .expect("add allow");

    authorize(&state, 1001, "workspace.exec").expect("allow rule should grant access");
    let _ = fs::remove_dir_all(state);
}

#[test]
fn deny_rule_overrides_allow() {
    let state = state_dir("enclave-policy-deny");
    set_default_allow(&state, true).expect("set default");
    add_allow_rule(&state, Some(1002), "workspace.*", Vec::new(), Vec::new()).expect("add allow");
    add_deny_rule(
        &state,
        Some(1002),
        "workspace.destroy",
        Vec::new(),
        Vec::new(),
    )
    .expect("add deny");

    let denied = authorize(&state, 1002, "workspace.destroy");
    assert!(denied.is_err());
    let _ = fs::remove_dir_all(state);
}

#[test]
fn uid_specific_rule_overrides_wildcard_rule() {
    let state = state_dir("enclave-policy-uid-override");
    set_default_allow(&state, false).expect("set default");
    add_allow_rule(&state, None, "sandbox.*", Vec::new(), Vec::new()).expect("add wildcard allow");
    add_deny_rule(
        &state,
        Some(2000),
        "sandbox.destroy",
        Vec::new(),
        Vec::new(),
    )
    .expect("add uid deny");

    assert!(authorize(&state, 2000, "sandbox.destroy").is_err());
    authorize(&state, 3000, "sandbox.destroy").expect("wildcard allow should permit other uid");
    let _ = fs::remove_dir_all(state);
}

#[test]
fn wildcard_matching_applies() {
    let state = state_dir("enclave-policy-wildcard");
    set_default_allow(&state, false).expect("set default");
    clear_rules(&state, None).expect("clear rules");
    add_allow_rule(&state, Some(1003), "workspace.*", Vec::new(), Vec::new())
        .expect("add wildcard allow");

    authorize(&state, 1003, "workspace.exec").expect("wildcard should match exec");
    authorize(&state, 1003, "workspace.logs").expect("wildcard should match logs");
    let _ = fs::remove_dir_all(state);
}

#[test]
fn scoped_allow_grants_only_its_sandbox() {
    let state = state_dir("enclave-policy-scoped");
    set_default_allow(&state, false).expect("set default");
    add_allow_rule(
        &state,
        Some(1004),
        "workspace.*",
        vec!["devbox".to_string()],
        Vec::new(),
    )
    .expect("add scoped allow");

    authorize_scoped(&state, 1004, "workspace.exec", Some("devbox"), Some("app"))
        .expect("scoped grant allows its sandbox");
    assert!(authorize_scoped(&state, 1004, "workspace.exec", Some("other"), Some("app")).is_err());
    assert!(authorize_scoped(&state, 1004, "workspace.exec", None, None).is_err());
    let _ = fs::remove_dir_all(state);
}

#[test]
fn scoped_rules_upsert_by_identity_not_uid() {
    let state = state_dir("enclave-policy-upsert");
    set_default_allow(&state, false).expect("set default");
    add_allow_rule(
        &state,
        Some(1005),
        "workspace.exec",
        vec!["one".to_string()],
        Vec::new(),
    )
    .expect("first scope");
    // Same uid and scopes merges into one rule.
    add_allow_rule(
        &state,
        Some(1005),
        "workspace.logs",
        vec!["one".to_string()],
        Vec::new(),
    )
    .expect("same scope");
    // Different scopes are a second rule, not a broadened first one.
    add_allow_rule(&state, Some(1005), "workspace.exec", Vec::new(), Vec::new()).expect("unscoped");

    authorize_scoped(&state, 1005, "workspace.logs", Some("one"), None)
        .expect("merged action works in its scope");
    assert!(authorize_scoped(&state, 1005, "workspace.logs", Some("two"), None).is_err());
    authorize_scoped(&state, 1005, "workspace.exec", Some("two"), None)
        .expect("unscoped rule is independent");
    let _ = fs::remove_dir_all(state);
}
