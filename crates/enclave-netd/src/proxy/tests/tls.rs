use super::*;

#[test]
fn cert_failures_classify_apart_from_transport_errors() {
    // Only certificate rejections map to UpstreamCertInvalid;
    // transport and alert failures stay silent upstream errors.
    let cert = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
    );
    assert!(is_cert_failure(&cert));
    let bare = rustls::Error::NoCertificatesPresented;
    let missing = std::io::Error::new(std::io::ErrorKind::InvalidData, bare);
    assert!(is_cert_failure(&missing));
    let alert = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
    );
    assert!(!is_cert_failure(&alert));
    let plain = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
    assert!(!is_cert_failure(&plain));
}

#[test]
fn alpn_mismatch_fails_closed_both_directions() {
    // Adversarial: an h2-only client against the h1-only server
    // leg must fail the handshake on both sides (no overlap, no
    // fallback), never negotiate something the filter can't frame.
    let dir = std::env::temp_dir().join(format!("enclave-alpnx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let ca_paths = enclave_ca::ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&ca_paths.0).expect("read ca");
    let issuer = issuer_paths(&dir, &["o.test"]);
    let (leaf_pem, key_pem) = enclave_ca::issue_leaf(&issuer, "o.test").expect("leaf");
    let mut server_cfg = (*test_server_config(&leaf_pem, &key_pem)).clone();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(server_cfg);

    let (server_side, client_side) = tcp_pair();
    let client_thread = std::thread::spawn(move || {
        let mut config = (*test_client_config(&ca_pem)).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name).expect("client conn");
        let mut sock = client_side;
        while conn.is_handshaking() {
            if conn.complete_io(&mut sock).is_err() {
                return false;
            }
        }
        true
    });
    let mut server_conn = rustls::ServerConnection::new(server_cfg).expect("server conn");
    let mut sock = server_side;
    let mut server_done = true;
    while server_conn.is_handshaking() {
        if server_conn.complete_io(&mut sock).is_err() {
            server_done = false;
            break;
        }
    }
    assert!(!server_done, "server must reject h2-only");
    assert!(
        !client_thread.join().expect("client"),
        "client must fail too"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn peeked_prefix_feeds_a_complete_server_handshake() {
    // The intercept client leg, minus dial/upstream: peek a real
    // ClientHello, feed the consumed prefix via read_tls, then
    // drive. The handshake must complete and carry bytes both ways.
    let dir = std::env::temp_dir().join(format!("enclave-peekhs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let ca_paths = enclave_ca::ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&ca_paths.0).expect("read ca");
    let issuer = issuer_paths(&dir, &["o.test"]);
    let (leaf_pem, key_pem) = enclave_ca::issue_leaf(&issuer, "o.test").expect("leaf");
    let server_config = test_server_config(&leaf_pem, &key_pem);

    let (server_side, client_side) = tcp_pair();
    server_side
        .set_read_timeout(Some(Duration::from_secs(5)))
        .ok();
    let ca_clone = ca_pem.clone();
    let client_thread = std::thread::spawn(move || {
        let config = test_client_config(&ca_clone);
        let name = rustls::pki_types::ServerName::try_from("o.test".to_string()).expect("name");
        let conn = rustls::ClientConnection::new(config, name).expect("client conn");
        let mut tls = drive_client_handshake(conn, client_side);
        tls.write_all(b"ping").expect("write");
        tls.flush().expect("flush");
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).expect("read");
        reply
    });

    let peer: SocketAddr = "10.200.0.9:40000".parse().unwrap();
    let (peeked, prefix) = peek_client(&server_side, peer).expect("peek decides");
    match &peeked {
        Peeked::Tls(hello) => assert_eq!(hello.sni.as_deref(), Some("o.test")),
        other => panic!("must peek TLS, got {other:?}"),
    }
    assert!(!prefix.is_empty(), "peek must consume the flight");
    let mut server_conn = rustls::ServerConnection::new(server_config).expect("server conn");
    server_conn
        .read_tls(&mut &prefix[..])
        .expect("prefix feeds");
    // Same order as the intercept client leg: process the peeked
    // flight before the first socket read, else both sides wait.
    server_conn.process_new_packets().expect("flight processes");
    let mut tls = drive_server_handshake(server_conn, server_side);
    let mut got = [0u8; 4];
    tls.read_exact(&mut got).expect("server read");
    assert_eq!(&got, b"ping");
    tls.write_all(b"pong").expect("server write");
    tls.flush().expect("flush");
    drop(tls);
    let reply = client_thread.join().expect("client");
    assert_eq!(&reply, b"pong");
    let _ = std::fs::remove_dir_all(&dir);
}
