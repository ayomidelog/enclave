use super::*;

#[test]
fn new_model_writes_refuse_enforcing_legacy_policies() {
    let (state, workspace_path) = fixture_state("excl-new", "10.200.9.60");
    WorkspaceNetworkPolicy::from_preset("none")
        .expect("preset")
        .write(&workspace_path)
        .expect("write legacy");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    let error = set_netpolicy_doc(&state, "sb", "ws", bundle, None).expect_err("must refuse");
    assert!(
        format!("{error:#}").contains("legacy"),
        "unexpected error: {error:#}"
    );
    assert!(
        crate::network::policy_doc::read_doc(&workspace_path)
            .expect("read")
            .is_none(),
        "refused writes must not leave a document"
    );
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn legacy_writes_refuse_over_new_model_documents() {
    let (state, workspace_path) = fixture_state("excl-old", "10.200.9.61");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["example.com"], &[])],
    );
    crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
    .expect("store doc");
    let legacy = WorkspaceNetworkPolicy::from_preset("none").expect("preset");
    let error = set_workspace_network_policy_committed(&state, "sb", "ws", &legacy)
        .expect_err("must refuse");
    assert!(
        format!("{error:#}").contains("new-model"),
        "unexpected error: {error:#}"
    );
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn stopped_applies_record_intent_on_both_backends() {
    let (state, workspace_path) = fixture_state("stopped", "10.200.9.62");
    let bundle = raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("lan", &[], &["10.20.0.0/16"])],
    );
    let doc = crate::network::policy_doc::store_doc(
        &state,
        &workspace_path,
        bundle,
        None,
        AdminFlags::default(),
    )
    .expect("store");
    for backend in [
        crate::network::policy_doc::AppliedBackend::Nft,
        crate::network::policy_doc::AppliedBackend::Legacy,
    ] {
        let target = ApplyTarget {
            workspace_path: workspace_path.clone(),
            workspace_name: "app".to_string(),
            pid: None,
            runtime_starttime_ticks: None,
            assigned_ip: Some("10.200.9.62".to_string()),
            running: false,
            fresh: false,
            rootfs_path: None,
        };
        let compiled_full = compile(doc.bundle.clone(), AdminFlags::default()).expect("compiles");
        let report = apply_with_backend(
            &state,
            &target,
            &doc,
            doc.bundle.clone(),
            &compiled_full,
            backend,
        )
        .expect("stopped applies never touch the kernel");
        assert_eq!(report["generation"], serde_json::json!(1));
        assert_eq!(report["running"], serde_json::json!(false));
        assert_eq!(report["flows_revoked"], serde_json::json!(0));
        let applied = crate::network::policy_doc::read_applied(&workspace_path)
            .expect("read")
            .expect("recorded");
        assert_eq!(applied.generation, 1);
        assert_eq!(applied.backend, backend);
    }
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn revocation_condemns_narrowed_shared_and_unattributed() {
    use std::collections::HashMap;
    use std::net::IpAddr;

    let lists = enclave_netpolicy::lists::SnapshotStore::new();
    let compile_bundle = |bundle| {
        compile(bundle, AdminFlags::default())
            .expect("compiles")
            .policy
    };
    // Narrowing: the name that admitted the address lost access.
    let narrowed = compile_bundle(raw_bundle(DefaultAction::Deny, Vec::new()));
    let mut attribution = HashMap::new();
    attribution.insert(
        "93.184.216.34".parse::<IpAddr>().unwrap(),
        vec!["gone.example".to_string()],
    );
    let condemn = revoke_condemned(&narrowed, &lists, &attribution, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
    // Unchanged: the admitting name still allows.
    let kept = compile_bundle(raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["gone.example"], &[])],
    ));
    let condemn = revoke_condemned(&kept, &lists, &attribution, false);
    assert!(!condemn("93.184.216.34".parse().unwrap()));
    // Shared IP: any denied admitter condemns.
    let mut shared = HashMap::new();
    shared.insert(
        "93.184.216.34".parse::<IpAddr>().unwrap(),
        vec!["gone.example".to_string(), "kept.example".to_string()],
    );
    let partial = compile_bundle(raw_bundle(
        DefaultAction::Deny,
        vec![allow_rule("a", &["kept.example"], &[])],
    ));
    let condemn = revoke_condemned(&partial, &lists, &shared, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
    // Unattributed: default-deny condemns, default-allow keeps.
    let empty: HashMap<IpAddr, Vec<String>> = HashMap::new();
    let condemn = revoke_condemned(&narrowed, &lists, &empty, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
    let open = compile_bundle(raw_bundle(DefaultAction::Allow, Vec::new()));
    let condemn = revoke_condemned(&open, &lists, &empty, false);
    assert!(!condemn("93.184.216.34".parse().unwrap()));
    // ...unless a CIDR deny matches the address itself.
    let mut blocked = allow_rule("d", &[], &["93.184.216.0/24"]);
    blocked.action = enclave_netpolicy::rule::Action::Deny;
    let lan = compile_bundle(raw_bundle(DefaultAction::Allow, vec![blocked]));
    let condemn = revoke_condemned(&lan, &lists, &empty, false);
    assert!(condemn("93.184.216.34".parse().unwrap()));
}
