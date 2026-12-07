use super::*;

#[test]
fn name_gate_admits_url_hosts_for_t4() {
    let mut rule = raw_rule("files", Action::Allow, &[]);
    rule.urls = vec!["http://files.test/pub/**".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    // The host passes the gate (paths judge at T4); strangers refuse.
    let admitted = name_admitted(&policy, &normalize_name("files.test").unwrap(), &lists);
    assert_eq!(
        admitted,
        Some(("files".to_string(), Some(Layer::Workspace)))
    );
    let denied = name_admitted(&policy, &normalize_name("other.test").unwrap(), &lists);
    assert_eq!(denied, None);
}

#[test]
fn name_gate_admits_listed_denies_unlisted() {
    let mut web = raw_rule("web", Action::Allow, &["example.com"]);
    web.cidrs = vec!["10.0.0.0/8".to_string()];
    let policy = workspace_policy(vec![web], DefaultAction::Deny);
    let lists = EmptyLists;
    let admitted = name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists);
    assert_eq!(admitted, Some(("web".to_string(), Some(Layer::Workspace))));
    // The CIDR branch must not admit the name: an unlisted SNI to
    // an admitted address denies.
    let denied = name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists);
    assert_eq!(denied, None);
}

#[test]
fn name_gate_deny_rules_win_and_cidr_only_rules_abstain() {
    let mut lan = raw_rule("lan", Action::Allow, &[]);
    lan.cidrs = vec!["10.0.0.0/8".to_string()];
    let policy = workspace_policy(
        vec![
            lan,
            raw_rule("web", Action::Allow, &["example.com"]),
            raw_rule("bad", Action::Deny, &["evil.test"]),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("evil.test").unwrap(), &lists),
        None
    );
    // CIDR-only rules carry no names, so they neither admit nor deny.
    assert_eq!(
        name_admitted(&policy, &normalize_name("other.test").unwrap(), &lists),
        None
    );
}

#[test]
fn name_gate_lets_unseen_qualifiers_through_to_their_tier() {
    // A deny scoped to a port the gate cannot see stays silent:
    // the tier that learns the port delivers the deny instead of
    // the gate killing the whole name early. An unscoped deny on
    // the same name still blocks it.
    let mut scoped = raw_rule("scoped", Action::Deny, &["example.com"]);
    scoped.ports = vec![enclave_netpolicy::rule::PortSpecWire::Single(8443)];
    let policy = workspace_policy(
        vec![raw_rule("web", Action::Allow, &["example.com"]), scoped],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
        Some(("web".to_string(), Some(Layer::Workspace)))
    );
    let policy = workspace_policy(
        vec![
            raw_rule("web", Action::Allow, &["example.com"]),
            raw_rule("bad", Action::Deny, &["example.com"]),
        ],
        DefaultAction::Deny,
    );
    assert_eq!(
        name_admitted(&policy, &normalize_name("example.com").unwrap(), &lists),
        None
    );
}

#[test]
fn name_gate_prefers_higher_layer_over_specificity() {
    // A narrow workspace rule must not out-attribute a broad
    // system rule: layer precedence wins, specificity only
    // breaks ties within one layer.
    let policy = layered_policy(
        vec![
            (
                Layer::System,
                vec![raw_rule("corp", Action::Allow, &["*.example.com"])],
            ),
            (
                Layer::Workspace,
                vec![raw_rule("exact", Action::Allow, &["api.example.com"])],
            ),
        ],
        DefaultAction::Deny,
    );
    let lists = EmptyLists;
    assert_eq!(
        name_admitted(&policy, &normalize_name("api.example.com").unwrap(), &lists),
        Some(("corp".to_string(), Some(Layer::System)))
    );
}
