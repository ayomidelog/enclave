use super::*;

#[test]
fn ip_contexts_answer_from_ip_rules_and_default_only() {
    // A domain allow must not admit an IP literal: without a name
    // there is nothing for it to match, and the packet path only
    // knows IP rules plus the default.
    let policy = workspace_policy(
        vec![raw_rule("web", Action::Allow, &["example.com"])],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    let ctx = request_ctx("10.9.0.5", None, None, None, None).unwrap();
    assert_eq!(ctx.tier, Tier::T1);
    let decision = decide(&policy, &ctx, &lists);
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(decision.terminal.rule_id, "default");
    let mut lan = raw_rule("lan", Action::Allow, &[]);
    lan.cidrs = vec!["10.0.0.0/8".to_string()];
    let policy = workspace_policy(
        vec![raw_rule("web", Action::Allow, &["example.com"]), lan],
        DefaultAction::Deny,
    );
    let decision = decide(&policy, &ctx, &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "lan");
}

#[test]
fn url_rules_without_a_url_check_their_host() {
    // Below T4 the path is unknown but the host is not: a name the
    // host does not cover rules the rule out instead of granting
    // through it.
    let mut rule = raw_rule("gh-org", Action::Allow, &[]);
    rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    assert_eq!(
        decide(&policy, &ctx("evil.com"), &lists).verdict,
        Verdict::Deny
    );
    assert_eq!(
        decide(&policy, &ctx("github.com"), &lists).verdict,
        Verdict::Allow,
        "a covered host still resolves so T4 can judge the path"
    );
}

#[test]
fn request_ctx_inherits_url_port() {
    // An explicit URL port feeds port-scoped rules; without it a
    // deny on that port evaluates to Unknown and never fires.
    let ctx = request_ctx("https://files.test:8443/pub", None, None, None, None).unwrap();
    assert_eq!(ctx.dst_port, Some(8443));
    let ctx = request_ctx("https://files.test/pub", None, None, None, None).unwrap();
    assert_eq!(ctx.dst_port, Some(443));
    let ctx = request_ctx("https://files.test/pub", None, Some(9443), None, None).unwrap();
    assert_eq!(ctx.dst_port, Some(9443));
}

#[test]
fn name_gate_default_allow_admits_unlisted() {
    let policy = workspace_policy(
        vec![
            raw_rule("web", Action::Allow, &["example.com"]),
            raw_rule("bad", Action::Deny, &["evil.test"]),
        ],
        DefaultAction::Allow,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
        Some(("web".to_string(), Some(Layer::Workspace)))
    );
    assert_eq!(
        name_admitted(&policy, &normalize_name("random.test").unwrap(), &lists),
        Some(("default".to_string(), Some(Layer::Workspace)))
    );
    assert_eq!(
        name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists),
        None
    );
}

#[test]
fn deny_wins_and_default_applies() {
    let policy = workspace_policy(
        vec![
            raw_rule("allow-all", Action::Allow, &["**.example.com"]),
            raw_rule("deny-bad", Action::Deny, &["bad.example.com"]),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    let denied = decide(&policy, &ctx("bad.example.com"), &lists);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.terminal.rule_id, "deny-bad");
    let allowed = decide(&policy, &ctx("good.example.com"), &lists);
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(allowed.terminal.rule_id, "allow-all");
    let fallback = decide(&policy, &ctx("other.org"), &lists);
    assert_eq!(fallback.verdict, Verdict::Deny);
    assert_eq!(fallback.reason, Reason::Default);
}

#[test]
fn hardcoded_protections_fire_first() {
    let policy = workspace_policy(
        vec![raw_rule("allow-all", Action::Allow, &["**.example.com"])],
        DefaultAction::Allow,
    );
    let lists = EmptyLists;
    let mut metadata = ctx("example.com");
    metadata.tier = Tier::T1;
    metadata.dst_ip = Some("169.254.169.254".parse().unwrap());
    let decision = decide(&policy, &metadata, &lists);
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(decision.reason, Reason::Builtin);
}

#[test]
fn url_conditions_are_unknown_below_t4() {
    let mut rule = raw_rule("gh-org", Action::Allow, &[]);
    rule.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    let decision = decide(&policy, &ctx("github.com"), &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "gh-org");
}

#[test]
fn known_matches_beat_unknown_matches_in_attribution() {
    let mut vague = raw_rule("vague-url", Action::Allow, &[]);
    vague.urls = vec!["https://github.com/ayomidelog/**".to_string()];
    let policy = workspace_policy(
        vec![
            vague,
            raw_rule("exact-npm", Action::Allow, &["registry.npmjs.org"]),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    let decision = decide(&policy, &ctx("registry.npmjs.org"), &lists);
    assert_eq!(decision.verdict, Verdict::Allow);
    assert_eq!(decision.terminal.rule_id, "exact-npm");
}
