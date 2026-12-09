use super::*;

#[test]
fn connection_guard_enforces_global_cap() {
    let counts = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(Mutex::new(ForwarderStats::default()));
    let mut held = Vec::new();
    for index in 0..MAX_PROXIED_TOTAL {
        let workspace: IpAddr = format!("10.{}.{}.1", index / 256, index % 256)
            .parse()
            .unwrap();
        held.push(ConnGuard::acquire(&counts, &stats, workspace).expect("headroom below the cap"));
    }
    assert!(
        ConnGuard::acquire(&counts, &stats, "10.201.0.1".parse().unwrap()).is_none(),
        "the global cap refuses past {MAX_PROXIED_TOTAL}"
    );
    drop(held);
    assert!(
        ConnGuard::acquire(&counts, &stats, "10.201.0.1".parse().unwrap()).is_some(),
        "released flows free the cap"
    );
    // The per-workspace cap still binds below the global one.
    let mut single = Vec::new();
    for _ in 0..MAX_PROXIED_PER_WORKSPACE {
        single.push(
            ConnGuard::acquire(&counts, &stats, "10.202.0.1".parse().unwrap())
                .expect("headroom below the per-workspace cap"),
        );
    }
    assert!(
        ConnGuard::acquire(&counts, &stats, "10.202.0.1".parse().unwrap()).is_none(),
        "the per-workspace cap refuses past {MAX_PROXIED_PER_WORKSPACE}"
    );
}

#[test]
fn intercept_ech_splices_per_outer_name_when_allowed() {
    let policy = workspace_policy();
    let hello = enclave_netpolicy::peek::ClientHello {
        sni: Some("example.com".to_string()),
        alpn: Vec::new(),
        has_ech: true,
    };
    assert!(matches!(
        intercept_decision(None, &policy.compiled.policy, &hello),
        Intercept::Deny(Reason::EchBlocked)
    ));
    let mut outer = workspace_policy();
    Arc::get_mut(&mut outer)
        .expect("sole owner")
        .compiled
        .policy
        .tls
        .ech = enclave_netpolicy::policy::EchMode::OuterSniOnly;
    assert!(matches!(
        intercept_decision(None, &outer.compiled.policy, &hello),
        Intercept::Splice
    ));
}

#[test]
fn soft_denied_explicit_connect_refuses_without_dialing() {
    use std::io::Read;
    let (proxy, _records) = test_proxy();
    let mut policy = workspace_policy();
    Arc::get_mut(&mut policy)
        .expect("sole owner")
        .compiled
        .policy
        .mode = Mode::Monitor;
    let (mut client_side, proxy_side) = tcp_pair();
    let peeked = Peeked::Http(peek::HttpRequestLine {
        method: "CONNECT".to_string(),
        target: "evil.test:443".to_string(),
        host: Some("evil.test".to_string()),
    });
    proxy.serve_explicit(
        proxy_side,
        policy,
        "10.200.0.9:40000".parse().unwrap(),
        "10.200.0.9".parse().unwrap(),
        peeked,
        Vec::new(),
    );
    let mut out = Vec::new();
    client_side.read_to_end(&mut out).ok();
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.contains("403"),
        "soft-denied CONNECT refuses, got: {text}"
    );
    assert!(!text.contains("200"), "must not tunnel: {text}");
}

#[test]
fn block_page_names_the_workspace_in_its_hint() {
    let policy = workspace_policy();
    let page = render_http403(
        &policy.compiled.policy,
        Some("web"),
        Some(Layer::Workspace),
        &policy.workspace_name,
        "GET https://example.com/",
    );
    let text = String::from_utf8(page).expect("utf8");
    assert!(text.contains("rule: web (workspace layer)"));
    assert!(text.contains("enclave network explain app GET https://example.com/"));
    assert!(!text.contains("10.200"), "no raw addresses in the hint");
}

#[test]
fn revoke_closes_tracked_flows_and_unregisters() {
    use std::io::Read;
    let table: FlowTable = Arc::new(Mutex::new(HashMap::new()));
    let ids = Arc::new(AtomicU64::new(1));
    let workspace: IpAddr = "10.200.0.9".parse().unwrap();
    let (client, mut probe) = tcp_pair();
    let (upstream, _) = tcp_pair();
    let guard = FlowGuard::register(
        &table,
        &ids,
        workspace,
        ProxyMode::Splice,
        &client,
        &upstream,
    )
    .expect("registers");
    assert_eq!(revoke_flows_in(&table, workspace), 1);
    // The shutdown lands on the shared socket: the far end reads
    // EOF instead of hanging.
    let mut byte = [0u8; 1];
    assert_eq!(probe.read(&mut byte).expect("read"), 0);
    drop(guard);
    assert!(table.lock().expect("lock").is_empty());
    assert_eq!(revoke_flows_in(&table, workspace), 0);
}

#[test]
fn live_counts_split_workspaces_and_modes() {
    let table: FlowTable = Arc::new(Mutex::new(HashMap::new()));
    let ids = Arc::new(AtomicU64::new(1));
    let one: IpAddr = "10.200.0.9".parse().unwrap();
    let two: IpAddr = "10.200.0.10".parse().unwrap();
    let (client_a, _) = tcp_pair();
    let (upstream_a, _) = tcp_pair();
    let (client_b, _) = tcp_pair();
    let (upstream_b, _) = tcp_pair();
    let (client_c, _) = tcp_pair();
    let (upstream_c, _) = tcp_pair();
    let _a = FlowGuard::register(&table, &ids, one, ProxyMode::Splice, &client_a, &upstream_a)
        .expect("registers");
    let _b = FlowGuard::register(
        &table,
        &ids,
        one,
        ProxyMode::Intercept,
        &client_b,
        &upstream_b,
    )
    .expect("registers");
    let _c = FlowGuard::register(&table, &ids, two, ProxyMode::Splice, &client_c, &upstream_c)
        .expect("registers");
    let live = count_live(&table.lock().expect("lock"));
    assert_eq!(live.len(), 3);
    assert!(live.contains(&crate::control::ProxyLive {
        workspace: one,
        mode: "splice".to_string(),
        connections: 1,
    }));
    assert!(live.contains(&crate::control::ProxyLive {
        workspace: one,
        mode: "intercept".to_string(),
        connections: 1,
    }));
    assert!(live.contains(&crate::control::ProxyLive {
        workspace: two,
        mode: "splice".to_string(),
        connections: 1,
    }));
}

#[test]
fn transparent_connect_is_rejected_like_unknown_bytes() {
    let policy = policy(
        DefaultAction::Deny,
        vec![raw_rule("web", RuleAction::Allow, &["example.com"], &[])],
    );
    let request = Peeked::Http(enclave_netpolicy::peek::HttpRequestLine {
        method: "CONNECT".to_string(),
        target: "example.com:443".to_string(),
        host: Some("example.com".to_string()),
    });
    let denied = decide_connection(&policy, false, &request, &dst("93.184.216.34"), &EmptyLists);
    assert!(matches!(denied.verdict, T3Verdict::Deny(DenyHow::Reset)));
    assert_eq!(denied.record, RecordVerdict::Deny);
    assert_eq!(denied.reason, Reason::UnknownProtocol);
    assert_eq!(denied.method.as_deref(), Some("CONNECT"));
}
