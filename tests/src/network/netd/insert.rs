use super::*;

#[test]
fn insertions_refuse_without_an_applied_policy() {
    let mut gate = gate_fixture();
    let ip = "10.200.9.11".parse().unwrap();
    let (admitted, reason) = handle_insert(
        &mut gate,
        ip,
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::UnknownWorkspace.reason()));
}

#[test]
fn list_admissions_land_in_per_list_sets() {
    let mut gate = InsertionGate::new();
    gate.set_applied(
        "10.200.9.20".parse().unwrap(),
        AppliedInfo {
            generation: 1,
            rule_ids: vec!["web".to_string()],
            list_ids: vec!["list:ads@3".to_string()],
            url_hosts: Vec::new(),
            project: "default".to_string(),
            netns: None,
        },
    );
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "evil.test",
        Some("list:ads@3"),
        &["203.0.113.7".parse().unwrap()],
        300,
        &|_| Some(stub_target()),
        &|_, set_v4, set_v6, _, _, comment| {
            seen.lock().unwrap().push((
                set_v4.to_string(),
                set_v6.to_string(),
                comment.to_string(),
            ));
            Ok(())
        },
    );
    assert!(admitted, "{reason:?}");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(
            "list_v4_0".to_string(),
            "list_v6_0".to_string(),
            "evil.test list:ads@3".to_string()
        )]
    );
    // Unapplied list references refuse like unknown rules.
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "evil.test",
        Some("list:other@1"),
        &["203.0.113.7".parse().unwrap()],
        300,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
}

#[test]
fn admissions_reach_exec_with_clamped_ttl_and_attribution() {
    let mut gate = applied_gate("10.200.9.13", 1, &["npm", "r"]);
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.13".parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        99_999,
        &|_| Some(stub_target()),
        &|pid, set_v4, set_v6, addrs, ttl, comment| {
            seen.lock().unwrap().push((
                pid,
                set_v4.to_string(),
                set_v6.to_string(),
                addrs.to_vec(),
                ttl,
                comment.to_string(),
            ));
            Ok(())
        },
    );
    assert!(admitted);
    assert!(reason.is_none());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, 424242);
    assert_eq!(seen[0].1, "allowed_v4_0");
    assert_eq!(seen[0].2, "allowed_v6_0");
    assert_eq!(seen[0].4, MAX_INSERT_TTL_SECS);
    assert_eq!(seen[0].5, "registry.npmjs.org npm");
    let window = gate
        .counts
        .get(&"10.200.9.13".parse().unwrap())
        .expect("counts recorded");
    assert_eq!((window.v4, window.v6), (1, 0));
}

#[test]
fn unknown_rules_refuse_and_defaults_map_to_shared_sets() {
    let mut gate = applied_gate("10.200.9.20", 1, &["npm"]);
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("ghost"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::UnknownRule.reason()));
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.20".parse().unwrap(),
        1,
        "example.com",
        None,
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|pid, set_v4, set_v6, _, _, _| {
            seen.lock()
                .unwrap()
                .push((pid, set_v4.to_string(), set_v6.to_string()));
            Ok(())
        },
    );
    assert!(admitted);
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(424242, "allowed_v4".to_string(), "allowed_v6".to_string())]
    );
}

#[test]
fn failed_executions_refuse_without_committing_capacity() {
    let mut gate = applied_gate("10.200.9.14", 1, &["npm", "r"]);
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.14".parse().unwrap(),
        1,
        "registry.npmjs.org",
        Some("npm"),
        &["93.184.216.34".parse().unwrap()],
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| anyhow::bail!("nft is gone"),
    );
    assert!(!admitted);
    assert!(reason.unwrap_or_default().contains("nft insertion failed"));
    assert!(!gate.counts.contains_key(&"10.200.9.14".parse().unwrap()));
}

#[test]
fn oversized_and_empty_insertions_short_circuit() {
    let mut gate = applied_gate("10.200.9.15", 1, &["npm", "r"]);
    let many = vec!["93.184.216.34".parse().unwrap(); MAX_ADDRS_PER_REQUEST + 1];
    let (admitted, reason) = handle_insert(
        &mut gate,
        "10.200.9.15".parse().unwrap(),
        1,
        "x.example",
        Some("r"),
        &many,
        310,
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    assert_eq!(reason.as_deref(), Some(Refusal::Oversized.reason()));
    let (admitted, _) = handle_insert(
        &mut gate,
        "10.200.9.15".parse().unwrap(),
        1,
        "x.example",
        Some("r"),
        &[],
        310,
        &|_| panic!("lookup must not run"),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(admitted);
}
