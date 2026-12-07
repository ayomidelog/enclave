use super::*;

#[test]
fn cached_answers_serve_without_upstreaming() {
    let cached = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    let first = ask(&cached, 0x100b, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    assert_eq!(&first[0..2], &[0x10, 0x0b]);
    cached
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit once");
    let second =
        ask(&cached, 0x200b, b"\x08registry\x05npmjs\x03org\x00", 1).expect("served from cache");
    assert_eq!(&second[0..2], &[0x20, 0x0b]);
    assert_eq!(&second[2..], &first[2..]);
    assert!(cached.upstream_queries.try_recv().is_err());
    let _ = next_record(&cached);
    let record = next_record(&cached);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.answers, vec!["93.184.216.34".to_string()]);
}

#[test]
fn negative_answers_cache_on_the_soa_minimum() {
    let mname = b"\x02ns\x07example\x03com\x00";
    let rname = b"\x05admin\x07example\x03com\x00";
    let mut rdata = Vec::from(&mname[..]);
    rdata.extend_from_slice(rname);
    for value in [1u32, 7200, 3600, 1209600, 120] {
        rdata.extend_from_slice(&value.to_be_bytes());
    }
    let soa = rr(&[0xc0, 0x0c], dns_wire::RTYPE_SOA, 3600, &rdata);
    let nx = harness_with(
        bundle(
            Mode::Enforce,
            DefaultAction::Allow,
            Vec::new(),
            DnsPolicy::default(),
        ),
        1,
        Vec::new(),
        vec![soa],
        3,
        (true, true),
    );
    let first = ask(&nx, 0x100f, b"\x07missing\x07example\x03com\x00", 1).expect("relayed");
    assert_eq!(first[3] & 0x0f, 3);
    nx.upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit once");
    let second =
        ask(&nx, 0x200f, b"\x07missing\x07example\x03com\x00", 1).expect("served from cache");
    assert_eq!(&second[0..2], &[0x20, 0x0f]);
    assert_eq!(second[3] & 0x0f, 3);
    assert!(nx.upstream_queries.try_recv().is_err());
    assert!(nx.daemon.requests.try_recv().is_err());
}

#[test]
fn cache_reput_does_not_grow_the_order_queue() {
    let cache = DnsCache::new();
    let key = CacheKey {
        workspace: "10.200.0.1".parse().unwrap(),
        generation: 1,
        name: "x.test".to_string(),
        qtype: 1,
    };
    for _ in 0..100 {
        cache.put(key.clone(), vec![1], Vec::new(), 300);
    }
    let inner = cache.inner.lock().expect("lock");
    assert_eq!(inner.map.len(), 1);
    assert_eq!(
        inner.order.len(),
        1,
        "re-put must refresh in place, not queue duplicates"
    );
}

#[test]
fn cache_entries_do_not_cross_generations() {
    let first = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 300)],
        true,
    );
    ask(&first, 0x1010, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    first
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit");
    // Same enforcer, new generation: the old template must not serve.
    let policy2 = workspace_policy(allowlist_bundle(), 2);
    first
        .enforcer
        .policies
        .lock()
        .expect("table")
        .insert(WORKSPACE.parse().unwrap(), Arc::clone(&policy2));
    let response = first
        .enforcer
        .handle(
            &query_packet(0x2010, b"\x08registry\x05npmjs\x03org\x00", 1),
            peer(),
            Protocol::Udp,
            &first.upstreams,
            &policy2,
        )
        .expect("relayed");
    assert_eq!(&response[0..2], &[0x20, 0x10]);
    first
        .upstream_queries
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream hit again");
}

#[test]
fn eviction_drops_one_workspace_across_generations() {
    // Policy installs evict the re-rendered workspace so cached
    // answers resolve fresh and re-insert their pins; neighbors
    // keep serving from cache.
    let cache = DnsCache::new();
    let key = |workspace: &str, generation: u64| CacheKey {
        workspace: workspace.parse().unwrap(),
        generation,
        name: "svc.test".to_string(),
        qtype: 1,
    };
    cache.put(
        key("10.200.0.9", 2),
        vec![1],
        vec!["10.0.0.1".to_string()],
        300,
    );
    cache.put(
        key("10.200.0.9", 3),
        vec![2],
        vec!["10.0.0.2".to_string()],
        300,
    );
    cache.put(
        key("10.200.0.10", 2),
        vec![3],
        vec!["10.0.0.3".to_string()],
        300,
    );
    cache.evict_workspace("10.200.0.9".parse().unwrap());
    assert!(cache.get(&key("10.200.0.9", 2)).is_none());
    assert!(cache.get(&key("10.200.0.9", 3)).is_none());
    assert!(cache.get(&key("10.200.0.10", 2)).is_some());
}

#[test]
fn wire_ttls_clamp_to_the_effective_bounds() {
    let clamped = harness(
        allowlist_bundle(),
        1,
        vec![a_answer([93, 184, 216, 34], 86400)],
        true,
    );
    let response = ask(&clamped, 0x100d, b"\x08registry\x05npmjs\x03org\x00", 1).expect("relayed");
    let records = dns_wire::parse_answers(&response).expect("parses");
    assert_eq!(records[0].ttl, 3600);
    match clamped
        .daemon
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("insert requested")
    {
        NetdToDaemon::InsertAddrs { ttl_secs, .. } => assert_eq!(ttl_secs, 3610),
        other => panic!("expected insert, got {other:?}"),
    }
}
