use super::*;

#[test]
fn filter_urls_judge_origin_absolute_and_hostless_forms() {
    let (proxy, _) = test_proxy();
    let workspace = workspace_policy();
    let (client, _peer) = tcp_pair();
    let (upstream, _stub) = tcp_pair();
    let mut pump = FilterPump::new(
        Box::new(client),
        Box::new(upstream),
        Vec::new(),
        Duration::from_secs(5),
    )
    .expect("test pump constructor");
    let original: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();
    // Origin-form with Host: name and full URL.
    let (name, url, logged) = proxy
        .filter_url(
            &mut pump,
            &workspace,
            &filter_head("GET", "/a?x=1", Some("h.test")),
            &original,
            peer,
            RequestScheme::Http,
        )
        .expect("origin-form builds");
    assert_eq!(name.unwrap().as_str(), "h.test");
    assert_eq!(url.path_string(), "/a");
    assert_eq!(url.query, Some(vec![("x".to_string(), "1".to_string())]));
    assert_eq!(logged.as_deref(), Some("http://h.test/a"));
    // Matching absolute-form agrees with Host.
    let (name, _, _) = proxy
        .filter_url(
            &mut pump,
            &workspace,
            &filter_head("GET", "http://h.test/b", Some("h.test")),
            &original,
            peer,
            RequestScheme::Http,
        )
        .expect("absolute-form builds");
    assert_eq!(name.unwrap().as_str(), "h.test");
    // Absolute-form with a ported Host header judges the bare host.
    let (name, _, _) = proxy
        .filter_url(
            &mut pump,
            &workspace,
            &filter_head("GET", "http://h.test/b", Some("h.test:80")),
            &original,
            peer,
            RequestScheme::Http,
        )
        .expect("absolute-form with ported Host builds");
    assert_eq!(name.unwrap().as_str(), "h.test");
    // Hostless origin-form judges the destination IP, never a name.
    let (name, url, _) = proxy
        .filter_url(
            &mut pump,
            &workspace,
            &filter_head("GET", "/c", None),
            &original,
            peer,
            RequestScheme::Http,
        )
        .expect("hostless builds");
    assert!(name.is_none());
    assert!(matches!(url.host, HostRef::Ip(_)));
    // Smuggling shapes answer 400: scheme lies, Host mismatch,
    // non-path targets.
    for (target, host) in [
        ("https://h.test/a", Some("h.test")),
        ("http://evil.test/a", Some("h.test")),
        ("*", Some("h.test")),
        ("OPTIONS", Some("h.test")),
    ] {
        assert!(
            proxy
                .filter_url(
                    &mut pump,
                    &workspace,
                    &filter_head("GET", target, host),
                    &original,
                    peer,
                    RequestScheme::Http,
                )
                .is_none(),
            "{target} must not build"
        );
    }
}

#[test]
fn pump_relay_stays_fast() {
    // A steady-state framed exchange (parse head, relay to stub,
    // stream the response) stays far under 5ms at p99,
    // loopback and stub thread included. Guards framing-path
    // regressions without flaking on scheduling noise.
    const EXCHANGES: usize = 500;
    let (mut pump, mut test, seen) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec();
        EXCHANGES
    ]);
    let heads = "GET /a HTTP/1.1\r\nHost: h.test\r\n\r\n".repeat(EXCHANGES);
    test.write_all(heads.as_bytes()).expect("write");
    let mut samples = Vec::with_capacity(EXCHANGES);
    for _ in 0..EXCHANGES {
        let start = std::time::Instant::now();
        let (head, bytes) = pump.next_request().expect("head").expect("some");
        let end = pump.relay_exchange(&head, &bytes).expect("relay");
        samples.push(start.elapsed());
        assert_eq!(end, ExchangeEnd::Again);
    }
    drop(pump);
    drop(test);
    seen.join().expect("stub");
    samples.sort_unstable();
    let p99 = samples[samples.len() * 99 / 100];
    eprintln!("perf pump/relay p99={p99:?} (n={EXCHANGES}, loopback, budget=5ms)");
    assert!(
        p99 < Duration::from_millis(5),
        "pump relay p99 {p99:?} exceeds 5ms"
    );
}
