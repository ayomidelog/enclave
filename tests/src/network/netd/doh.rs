use super::*;

#[test]
fn doh_coverage_comes_from_the_seeded_networks() {
    let dir = temp_dir("doh-cover");
    let addrs: Vec<std::net::IpAddr> = ["8.8.8.8", "203.0.113.9", "2001:4860:4860::8888"]
        .iter()
        .map(|addr| addr.parse().unwrap())
        .collect();
    let fresh = doh_uncovered_addrs(&dir, &addrs);
    assert_eq!(fresh, vec![addrs[1]]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doh_feeds_land_in_the_fixed_doh_sets() {
    let mut gate = applied_gate("10.200.9.21", 1, &["web"]);
    let seen = std::sync::Mutex::new(Vec::new());
    let (admitted, reason) = handle_insert_doh(
        &mut gate,
        "10.200.9.21".parse().unwrap(),
        1,
        "dns.google",
        &["8.8.8.8".parse().unwrap()],
        300,
        &|addrs| addrs.to_vec(),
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
    assert!(admitted, "{reason:?}");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(
            424242,
            "doh_v4".to_string(),
            "doh_v6".to_string(),
            vec!["8.8.8.8".parse().unwrap()],
            300,
            "dns.google doh-feed".to_string()
        )]
    );
    // Stale generations refuse like policy insertions: a previous
    // generation must not feed a fresh namespace's doh sets.
    let (admitted, _) = handle_insert_doh(
        &mut gate,
        "10.200.9.21".parse().unwrap(),
        0,
        "dns.google",
        &["8.8.8.8".parse().unwrap()],
        300,
        &|addrs| addrs.to_vec(),
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(!admitted);
    // Covered addresses admit without executing, so the feed never
    // converts a permanent static element into an expiring one.
    let (admitted, _) = handle_insert_doh(
        &mut gate,
        "10.200.9.21".parse().unwrap(),
        1,
        "dns.google",
        &["8.8.8.8".parse().unwrap()],
        300,
        &|_| Vec::new(),
        &|_| Some(stub_target()),
        &|_, _, _, _, _, _| panic!("exec must not run"),
    );
    assert!(admitted);
}
