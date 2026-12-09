use super::*;

#[test]
fn filter_loop_answers_transparent_connect_with_502() {
    let (proxy, _records) = test_proxy();
    let policy = workspace_policy();
    let (pump, mut test, stub) = pump_with_stub(Vec::new());
    test.write_all(b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test\r\n\r\n")
        .expect("write");
    proxy.filter_loop(
        pump,
        &policy,
        "10.200.0.9:40000".parse().unwrap(),
        "93.184.216.34:443".parse().unwrap(),
        RequestScheme::Http,
    );
    let out = read_all(&mut test);
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 502 Bad Gateway"),
        "transparent CONNECT gets a final status, got: {text}"
    );
    stub.join().ok();
}

#[test]
fn pump_relays_pipelined_exchanges_framed() {
    let (mut pump, mut test, seen) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    ]);
    // Two pipelined requests in one write: framing pairs them.
    test.write_all(
        b"GET /a HTTP/1.1\r\nHost: h.test\r\n\r\nGET /b HTTP/1.1\r\nHost: h.test\r\n\r\n",
    )
    .expect("write");
    for _ in 0..2 {
        let (head, bytes) = pump.next_request().expect("head").expect("some");
        assert_eq!(
            pump.relay_exchange(&head, &bytes).expect("relay"),
            ExchangeEnd::Again
        );
    }
    drop(pump);
    let out = read_all(&mut test);
    assert_eq!(
        out,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );
    let seen = seen.join().expect("stub");
    assert!(seen.starts_with(b"GET /a HTTP/1.1"));
    assert!(seen
        .windows(17)
        .any(|window| window == b"GET /b HTTP/1.1\r\n"));
}

#[test]
fn pump_relays_chunked_bodies_and_switches_on_101() {
    let (mut pump, mut test, _) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec(),
    ]);
    test.write_all(b"GET /c HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Again
    );
    drop(pump);
    assert_eq!(
        read_all(&mut test),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    );
    // 101 hands the rest to the opaque splice.
    let (mut pump, mut test, _) = pump_with_stub(vec![
        b"HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\n\r\n".to_vec(),
    ]);
    test.write_all(
        b"GET /ws HTTP/1.1\r\nHost: h.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Splice
    );
    drop(pump);
    let out = read_all(&mut test);
    assert!(out.starts_with(b"HTTP/1.1 101 Switching"));
}

#[test]
fn pump_closes_on_tokens_and_unframed_bodies() {
    // Explicit close token.
    let (mut pump, mut test, _) = pump_with_stub(vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx".to_vec(),
    ]);
    test.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Close
    );
    drop(pump);
    assert!(read_all(&mut test).ends_with(b"x"));
    // Unframed bodies drain to EOF, then close however tokens read.
    let (listener, _) = (TcpListener::bind("127.0.0.1:0").expect("bind"), ());
    let addr = listener.local_addr().expect("addr");
    let stub = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut head = vec![0u8; 1024];
        let _ = stream.read(&mut head);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nhello")
            .expect("reply");
        stream.shutdown(std::net::Shutdown::Write).expect("eof");
    });
    let (client_side, mut test) = tcp_pair();
    let upstream = TcpStream::connect(addr).expect("dial stub");
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut pump = FilterPump::new(
        Box::new(client_side),
        Box::new(upstream),
        Vec::new(),
        Duration::from_secs(5),
    )
    .expect("test pump constructor");
    test.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .expect("write");
    let (head, bytes) = pump.next_request().expect("head").expect("some");
    assert_eq!(
        pump.relay_exchange(&head, &bytes).expect("relay"),
        ExchangeEnd::Close
    );
    drop(pump);
    assert!(read_all(&mut test).ends_with(b"hello"));
    stub.join().expect("stub");
}
