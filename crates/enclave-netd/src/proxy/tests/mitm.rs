use super::*;

#[test]
fn mitm_bridge_filters_decrypted_requests_per_url() {
    use crate::intercept::TlsInterception;

    let dir = std::env::temp_dir().join(format!("enclave-mitm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let ca_paths = enclave_ca::ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&ca_paths.0).expect("read ca");
    let issuer = issuer_paths(&dir, &["o.test"]);
    let mut roots = rustls::RootCertStore::empty();
    let mut cursor = std::io::BufReader::new(ca_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<_, _>>()
        .expect("roots parse");
    roots.add_parsable_certificates(certs);
    let tls = TlsInterception::with_roots_for_test(issuer.clone(), roots).expect("interception");

    // Origin stub: real TLS (its own leaf), scripted HTTP, and a
    // transcript proving what arrived decrypted.
    let (origin_leaf, origin_key) = enclave_ca::issue_leaf(&issuer, "o.test").expect("origin leaf");
    let origin_config = test_server_config(&origin_leaf, &origin_key);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let origin_addr = listener.local_addr().expect("origin addr");
    let stub = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..4 {
            let (sock, _) = listener.accept().expect("accept");
            sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let server =
                rustls::ServerConnection::new(Arc::clone(&origin_config)).expect("session");
            let mut tls = drive_server_handshake(server, sock);
            let mut head = vec![0u8; 4096];
            // One head per connection (a denied request never
            // arrives; the timeout moves past it and the transcript
            // assert below proves the absence).
            tls.sock.set_read_timeout(Some(Duration::from_secs(2))).ok();
            match tls.read(&mut head) {
                Ok(n) => seen.extend_from_slice(&head[..n]),
                Err(_) => continue,
            }
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
            let _ = tls.flush();
        }
        seen
    });

    let (proxy, records) = test_proxy();
    let mut allow = raw_rule("files", RuleAction::Allow, &[], &[]);
    allow.urls = vec!["https://o.test/pub/**".to_string()];
    let workspace = workspace_policy_with(vec![allow]);
    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();

    // One MITM leg pair per request: dial the origin directly
    // (no netns in unit tests), handshake both sides, filter.
    // Origin-form and https absolute-form judge identically: the
    // scheme matches the proved transport on this leg.
    for target in [
        "/pub/a",
        "https://o.test/pub/a",
        "/secret/a",
        "https://o.test/secret/a",
    ] {
        let (mitm_side, client_side) = tcp_pair();
        let ca_pem = ca_pem.clone();
        let target = target.to_string();
        let want = target.clone();
        let client_thread = std::thread::spawn(move || {
            let config = test_client_config(&ca_pem);
            let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
            let conn = rustls::ClientConnection::new(config, name).expect("client conn");
            let mut tls = drive_client_handshake(conn, client_side);
            tls.write_all(
                format!("GET {target} HTTP/1.1\r\nHost: o.test\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .expect("write");
            let mut out = Vec::new();
            let mut chunk = vec![0u8; 4096];
            loop {
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&chunk[..n]),
                }
            }
            out
        });
        // MITM server leg with an issued leaf.
        let (chain, key) = tls.leaf_for("o.test").expect("leaf");
        let server_config = tls.server_config(chain, key).expect("server config");
        let server = rustls::ServerConnection::new(Arc::new(server_config)).expect("session");
        mitm_side
            .set_read_timeout(Some(Duration::from_secs(5)))
            .ok();
        let mut server = server;
        let mut mitm_side = mitm_side;
        while server.is_handshaking() {
            server.complete_io(&mut mitm_side).expect("mitm handshake");
        }
        // Upstream leg, verified against the fixture roots.
        let upstream_sock = TcpStream::connect(origin_addr).expect("dial origin");
        upstream_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .ok();
        let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
        let upstream_conn = rustls::ClientConnection::new(Arc::clone(tls.client_config()), name)
            .expect("upstream conn");
        let mut upstream_conn = upstream_conn;
        let mut upstream_sock = upstream_sock;
        while upstream_conn.is_handshaking() {
            upstream_conn
                .complete_io(&mut upstream_sock)
                .expect("upstream handshake");
        }
        let pump = FilterPump::new(
            Box::new(TlsServerStream {
                inner: rustls::StreamOwned::new(server, mitm_side),
            }),
            Box::new(TlsClientStream {
                inner: rustls::StreamOwned::new(upstream_conn, upstream_sock),
            }),
            Vec::new(),
            Duration::from_secs(5),
        )
        .expect("test pump constructor");
        proxy.filter_loop(
            pump,
            &workspace,
            peer,
            origin_addr,
            enclave_netpolicy::url::RequestScheme::Https,
        );
        let out = client_thread.join().expect("client");
        let text = String::from_utf8_lossy(&out).into_owned();
        if want.contains("/pub/a") {
            assert!(text.contains("200 OK") && text.contains("hi"), "{text}");
        } else {
            assert!(text.contains("403"), "{text}");
        }
    }
    let seen = stub.join().expect("stub");
    let seen = String::from_utf8_lossy(&seen).into_owned();
    assert!(seen.contains("GET /pub/a"), "{seen}");
    assert!(seen.contains("GET https://o.test/pub/a"), "{seen}");
    assert!(
        !seen.contains("/secret/a"),
        "denied request reached origin: {seen}"
    );
    // T4 records carry the https URLs, one per judged request.
    let records: Vec<_> = (0..4)
        .map(|_| {
            records
                .recv_timeout(Duration::from_secs(5))
                .expect("record")
        })
        .collect();
    let allows = records
        .iter()
        .filter(|record| record.verdict == RecordVerdict::Allow)
        .collect::<Vec<_>>();
    let denies = records
        .iter()
        .filter(|record| record.verdict == RecordVerdict::Deny)
        .collect::<Vec<_>>();
    assert_eq!(allows.len(), 2);
    assert_eq!(denies.len(), 2);
    for record in &allows {
        assert_eq!(record.url.as_deref(), Some("https://o.test/pub/a"));
    }
    for record in &denies {
        assert_eq!(record.url.as_deref(), Some("https://o.test/secret/a"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
