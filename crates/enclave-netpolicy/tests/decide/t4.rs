use super::*;

#[test]
fn t4_judges_method_and_url_per_request() {
    // URL-only legs: matchers OR, so a domain leg would grant
    // past the URL regardless of path.
    let mut rule = raw_rule("files", Action::Allow, &[]);
    rule.urls = vec!["http://files.test/pub/**".to_string()];
    rule.methods = vec!["GET".to_string()];
    let policy = workspace_policy(vec![rule], DefaultAction::Deny);
    let lists = EmptyLists;
    let t4 = |target: &str, method: &str| RequestCtx {
        tier: Tier::T4,
        protocol: Some(enclave_netpolicy::rule::Protocol::Tcp),
        dst_ip: Some("93.184.216.34".parse().unwrap()),
        dst_port: Some(80),
        name: Some(normalize_name("files.test").unwrap()),
        url: Some(RequestUrl::parse(target).unwrap()),
        method: Some(method.to_string()),
        host_local_allowed: false,
    };
    assert_eq!(
        decide(&policy, &t4("http://files.test/pub/a", "GET"), &lists).verdict,
        Verdict::Allow
    );
    // Wrong path denies; wrong method denies. The name alone
    // (no URL, as below T4) grants only provisionally through
    // unknowns — which is why the filter must judge per request.
    assert_eq!(
        decide(&policy, &t4("http://files.test/priv/a", "GET"), &lists).verdict,
        Verdict::Deny
    );
    assert_eq!(
        decide(&policy, &t4("http://files.test/pub/a", "POST"), &lists).verdict,
        Verdict::Deny
    );
    assert_eq!(
        decide(&policy, &ctx("files.test"), &lists).verdict,
        Verdict::Allow
    );
}

#[test]
fn t2_answer_collapse_attributes_url_hosts_to_a_live_rule() {
    // DNS topology for URL hosts: a files.test answer must relay and
    // pin into a live rule's T1 set (the daemon maps the terminal
    // rule id to its per-rule set), never collapse or fall to default.
    let mut files = raw_rule("files", Action::Allow, &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let server = raw_rule("server", Action::Allow, &["server.test"]);
    let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
    let lists = EmptyLists;
    let name_ctx = ctx("files.test");
    let provisional = decide(&policy, &name_ctx, &lists);
    assert_eq!(provisional.verdict, Verdict::Allow);
    let answers = vec!["10.200.0.2".parse().unwrap()];
    assert!(
        collapse_with_answers(&policy, &name_ctx, &answers, &lists).is_none(),
        "url-host answers must not collapse"
    );
    // Re-decision with the answer known attributes the URL rule
    // itself, so the pin lands in its own T1 set.
    let mut full = name_ctx.clone();
    full.dst_ip = Some("10.200.0.2".parse().unwrap());
    let owned = decide(&policy, &full, &lists);
    assert_eq!(owned.verdict, Verdict::Allow);
    assert_eq!(owned.terminal.rule_id, "files");
}

#[test]
fn t2_answer_collapse_prefers_a_known_cidr_leg_over_url_unknowns() {
    // The server rule's CIDR covers the answer, so the
    // collapse re-decision attributes the known CIDR leg (server)
    // over the URL rule's still-unknown legs. Either way the pin
    // lands in a live set and the redirect steers to T4.
    let mut server = raw_rule("server", Action::Allow, &["server.test"]);
    server.cidrs = vec!["10.200.0.0/24".to_string()];
    let mut files = raw_rule("files", Action::Allow, &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
    let lists = EmptyLists;
    let name_ctx = ctx("files.test");
    let answers = vec!["10.200.0.2".parse().unwrap()];
    assert!(
        collapse_with_answers(&policy, &name_ctx, &answers, &lists).is_none(),
        "covered answers must not collapse"
    );
    let mut full = name_ctx.clone();
    full.dst_ip = Some("10.200.0.2".parse().unwrap());
    let owned = decide(&policy, &full, &lists);
    assert_eq!(owned.verdict, Verdict::Allow);
    assert_eq!(owned.terminal.rule_id, "server");
}

#[test]
fn t4_projection_denies_paths_no_url_rule_covers() {
    // Through the T4 projection: the server rule's
    // CIDR grants against the full policy, but the projection (URL
    // rules only) denies /secret/a by default and allows /pub/a via
    // the files rule. This is what the proxy decides covered hosts
    // against.
    let mut server = raw_rule("server", Action::Allow, &["server.test"]);
    server.cidrs = vec!["10.200.0.0/24".to_string()];
    let mut files = raw_rule("files", Action::Allow, &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let policy = workspace_policy(vec![server, files], DefaultAction::Deny);
    let scoped = policy.url_projection().expect("projection exists");
    let lists = EmptyLists;
    let t4 = |target: &str| RequestCtx {
        tier: Tier::T4,
        protocol: Some(enclave_netpolicy::rule::Protocol::Tcp),
        dst_ip: Some("10.200.0.2".parse().unwrap()),
        dst_port: Some(80),
        name: Some(normalize_name("files.test").unwrap()),
        url: Some(RequestUrl::parse(target).unwrap()),
        method: Some("GET".to_string()),
        host_local_allowed: false,
    };
    let full = decide(&policy, &t4("http://files.test/secret/a"), &lists);
    assert_eq!(full.verdict, Verdict::Allow);
    assert_eq!(full.terminal.rule_id, "server");
    let denied = decide(&scoped, &t4("http://files.test/secret/a"), &lists);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert_eq!(denied.terminal.rule_id, "default");
    let allowed = decide(&scoped, &t4("http://files.test/pub/a"), &lists);
    assert_eq!(allowed.verdict, Verdict::Allow);
    assert_eq!(allowed.terminal.rule_id, "files");
}
