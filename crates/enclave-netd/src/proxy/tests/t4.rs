use super::*;

#[test]
fn t4_scopes_covered_hosts_to_their_url_rules() {
    // A connection-level server rule (domains plus a covering
    // CIDR) beside a URL-only files rule. The CIDR must
    // not grant paths the URL rule does not cover: /pub/a relays,
    // /secret/a 403s, and the origin never sees the denied path.
    let (proxy, records) = test_proxy();
    let server = raw_rule(
        "server",
        RuleAction::Allow,
        &["server.test"],
        &["10.200.0.0/24"],
    );
    let mut files = raw_rule("files", RuleAction::Allow, &[], &[]);
    files.urls = vec!["http://files.test/pub/**".to_string()];
    files.methods = vec!["GET".to_string()];
    let workspace = workspace_policy_with(vec![server, files]);
    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();
    let original: SocketAddr = "10.200.0.2:80".parse().unwrap();
    let run = |target: &str| {
        let (client_side, mut test) = tcp_pair();
        let (upstream_side, stub_end) = tcp_pair();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_task = std::sync::Arc::clone(&seen);
        let stub = std::thread::spawn(move || {
            let mut stub = stub_end;
            let mut buf = vec![0u8; 4096];
            // One request per run; the denied run sends none, so a
            // read timeout there is the expected silence.
            stub.set_read_timeout(Some(Duration::from_secs(2))).ok();
            if let Ok(n) = stub.read(&mut buf) {
                seen_task.lock().unwrap().extend_from_slice(&buf[..n]);
                let _ = stub.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood\n",
                );
            }
        });
        let pump = FilterPump::new(
            Box::new(client_side),
            Box::new(upstream_side),
            Vec::new(),
            Duration::from_secs(5),
        )
        .expect("test pump constructor");
        test.write_all(
            format!("GET {target} HTTP/1.1\r\nHost: files.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("write");
        proxy.filter_loop(pump, &workspace, peer, original, RequestScheme::Http);
        let mut back = Vec::new();
        test.read_to_end(&mut back).ok();
        stub.join().ok();
        let seen = seen.lock().unwrap().clone();
        (
            String::from_utf8_lossy(&back).into_owned(),
            String::from_utf8_lossy(&seen).into_owned(),
        )
    };
    let (back, seen) = run("/pub/a");
    assert!(
        back.contains("200 OK") && back.contains("good"),
        "covered path must relay: {back:?}"
    );
    assert!(
        seen.contains("GET /pub/a"),
        "origin must see the relay: {seen:?}"
    );
    let record = records
        .recv_timeout(Duration::from_secs(5))
        .expect("record");
    assert_eq!(record.tier, Tier::T4);
    assert_eq!(record.verdict, RecordVerdict::Allow);
    assert_eq!(record.rule_id.as_deref(), Some("files"));
    assert_eq!(record.url.as_deref(), Some("http://files.test/pub/a"));

    let (back, seen) = run("/secret/a");
    assert!(
        back.contains("403") && back.contains("Blocked by Enclave"),
        "uncovered path must 403: {back:?}"
    );
    assert!(
        !seen.contains("/secret/a"),
        "denied request reached origin: {seen:?}"
    );
    let record = records
        .recv_timeout(Duration::from_secs(5))
        .expect("record");
    assert_eq!(record.tier, Tier::T4);
    assert_eq!(record.verdict, RecordVerdict::Deny);
    assert_eq!(record.url.as_deref(), Some("http://files.test/secret/a"));
}
