use super::*;

#[test]
fn expired_rules_match_nothing() {
    let mut lapsed = raw_rule("lapsed", Action::Allow, &["old.test"]);
    lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
    let mut future = raw_rule("future", Action::Allow, &["new.test"]);
    future.expires_at = Some("2101-01-01T00:00:00Z".to_string());
    let policy = workspace_policy(vec![lapsed, future], DefaultAction::Deny);
    let lists = EmptyLists;
    let denied = decide(&policy, &ctx("old.test"), &lists);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.terminal.rule_id, "default");
    let allowed = decide(&policy, &ctx("new.test"), &lists);
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(allowed.terminal.rule_id, "future");
    // Considered lists name only live rules.
    assert!(!format!("{:?}", denied.path).contains("lapsed"));
    // The T3 name gate skips lapsed allows too.
    let gate = name_admitted(&policy, &normalize_name("old.test").unwrap(), &lists);
    assert_eq!(gate, None);
    let gate = name_admitted(&policy, &normalize_name("new.test").unwrap(), &lists);
    assert_eq!(gate, Some(("future".to_string(), Some(Layer::Workspace))));
}

#[test]
fn expired_denies_stop_blocking() {
    let mut lapsed = raw_rule("lapsed", Action::Deny, &["evil.test"]);
    lapsed.expires_at = Some("2001-01-01T00:00:00Z".to_string());
    let policy = workspace_policy(vec![lapsed], DefaultAction::Allow);
    let lists = EmptyLists;
    let decision = decide(&policy, &ctx("evil.test"), &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    // ...including through the CNAME-cloak scanner.
    assert_eq!(matches_deny(&policy, &ctx("evil.test"), &lists), None);
}
