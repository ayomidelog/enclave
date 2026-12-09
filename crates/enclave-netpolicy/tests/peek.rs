use enclave_netpolicy::peek::{
    parse_request_head, parse_response_head, peek, PeekInvalid, PeekResult, Peeked,
    MAX_HTTP_HEADERS,
};

/// One TLS record wrapping `body` as a handshake message.
fn record(body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x16, 0x03, 0x01];
    packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

#[test]
fn hellos_split_across_records_reassemble() {
    let hello = client_hello(Some("frag.test"), &[]);
    let body = &hello[5..];
    let cut = body.len() / 2;
    let mut fragmented = record(&body[..cut]);
    fragmented.extend_from_slice(&record(&body[cut..]));
    match peek(&fragmented) {
        PeekResult::Done(Peeked::Tls(parsed)) => {
            assert_eq!(parsed.sni.as_deref(), Some("frag.test"));
        }
        other => panic!("fragmented hello must reassemble, got {other:?}"),
    }
    // A partial second record asks for more rather than failing.
    match peek(&fragmented[..fragmented.len() - 3]) {
        PeekResult::NeedMore(_) => {}
        other => panic!("truncated fragment must ask for more, got {other:?}"),
    }
}

/// A ClientHello offering `sni` with optional extra extensions.
fn client_hello(sni: Option<&str>, extra_extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = sni {
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&list);
    }
    for (kind, data) in extra_extensions {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(data);
    }
    let mut body = vec![0x01];
    let mut hello = vec![0x03, 0x03];
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0x00);
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    hello.push(0x01);
    hello.push(0x00);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let length = hello.len() as u32;
    body.extend_from_slice(&length.to_be_bytes()[1..]);
    body.extend_from_slice(&hello);
    record(&body)
}

fn alpn_extension(protocols: &[&str]) -> (u16, Vec<u8>) {
    let mut names = Vec::new();
    for protocol in protocols {
        names.push(protocol.len() as u8);
        names.extend_from_slice(protocol.as_bytes());
    }
    let mut data = (names.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&names);
    (16, data)
}

#[test]
fn tls_sni_alpn_and_ech_parse() {
    let packet = client_hello(Some("example.com"), &[alpn_extension(&["h2", "http/1.1"])]);
    match peek(&packet) {
        PeekResult::Done(Peeked::Tls(hello)) => {
            assert_eq!(hello.sni.as_deref(), Some("example.com"));
            assert_eq!(hello.alpn, vec!["h2", "http/1.1"]);
            assert!(!hello.has_ech);
        }
        other => panic!("expected TLS, got {other:?}"),
    }
    let ech = client_hello(Some("front.example"), &[(0xfe0d, vec![0x00, 0x01])]);
    match peek(&ech) {
        PeekResult::Done(Peeked::Tls(hello)) => {
            assert_eq!(hello.sni.as_deref(), Some("front.example"));
            assert!(hello.has_ech);
        }
        other => panic!("expected TLS+ECH, got {other:?}"),
    }
    let bare = client_hello(None, &[]);
    match peek(&bare) {
        PeekResult::Done(Peeked::Tls(hello)) => {
            assert!(hello.sni.is_none());
            assert!(!hello.has_ech);
        }
        other => panic!("expected bare TLS, got {other:?}"),
    }
}

#[test]
fn tls_needs_more_until_the_record_completes() {
    let packet = client_hello(Some("example.com"), &[]);
    assert_eq!(peek(&[]), PeekResult::NeedMore(1));
    assert_eq!(peek(&packet[..3]), PeekResult::NeedMore(5));
    assert_eq!(peek(&packet[..10]), PeekResult::NeedMore(packet.len()));
    assert!(matches!(peek(&packet), PeekResult::Done(Peeked::Tls(_))));
}

#[test]
fn tls_overlong_and_truncated_records_reject() {
    let mut huge = vec![0x16, 0x03, 0x01, 0x50, 0x00];
    huge.extend_from_slice(&[0u8; 64]);
    assert_eq!(
        peek(&huge),
        PeekResult::Done(Peeked::Invalid(PeekInvalid::TlsRecordTooLong))
    );
    // Not a handshake message.
    let alert = record(&[0x15, 0x00, 0x00, 0x02, 0x02, 0x28]);
    assert_eq!(
        peek(&alert),
        PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls))
    );
    // Truncated mid-hello: framing intact, so ask for the rest.
    let packet = client_hello(Some("example.com"), &[]);
    let mut cut = packet.clone();
    cut.truncate(cut.len() - 4);
    assert!(matches!(peek(&cut), PeekResult::NeedMore(_)));
    // A non-hello handshake type in a complete record is malformed.
    let mut wrong_type = packet;
    wrong_type[5] = 0x02;
    assert_eq!(
        peek(&wrong_type),
        PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls))
    );
    // An extensions length running past the body is malformed too.
    let bare = client_hello(None, &[]);
    let mut overlong = bare.clone();
    let at = overlong.len() - 2;
    overlong[at] = 0xff;
    overlong[at + 1] = 0xff;
    assert_eq!(
        peek(&overlong),
        PeekResult::Done(Peeked::Invalid(PeekInvalid::BadTls))
    );
}

#[test]
fn http_method_and_host_parse_incrementally() {
    let head = b"GET /a?b=c HTTP/1.1\r\nHost: example.com:8080\r\nX-T: 1\r\n\r\n";
    assert_eq!(peek(&[]), PeekResult::NeedMore(1));
    assert!(matches!(peek(&head[..20]), PeekResult::NeedMore(_)));
    match peek(head) {
        PeekResult::Done(Peeked::Http(request)) => {
            assert_eq!(request.method, "GET");
            assert_eq!(request.target, "/a?b=c");
            assert_eq!(request.host.as_deref(), Some("example.com:8080"));
        }
        other => panic!("expected HTTP, got {other:?}"),
    }
    let no_host = b"GET / HTTP/1.0\r\n\r\n";
    match peek(no_host) {
        PeekResult::Done(Peeked::Http(request)) => {
            assert!(request.host.is_none());
        }
        other => panic!("expected hostless HTTP, got {other:?}"),
    }
}

#[test]
fn http_ambiguities_reject() {
    for raw in [
        // Two Host headers.
        "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
        // obs-fold continuation.
        "GET / HTTP/1.1\r\nHost: a.example\r\n folded\r\n\r\n",
        // Content-Length plus Transfer-Encoding.
        "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        // Doubled Content-Length.
        "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
        // Bad header name.
        "GET / HTTP/1.1\r\nHo st: a.example\r\n\r\n",
        // Bad request line.
        "GET  HTTP/1.1\r\nHost: a.example\r\n\r\n",
    ] {
        assert_eq!(
            peek(raw.as_bytes()),
            PeekResult::Done(Peeked::Invalid(PeekInvalid::BadHttp)),
            "{raw:?}"
        );
    }
    let mut big = b"GET / HTTP/1.1\r\nHost: a.example\r\nX-Pad: ".to_vec();
    big.resize(big.len() + MAX_HTTP_HEADERS, b'x');
    big.extend_from_slice(b"\r\n\r\n");
    assert_eq!(
        peek(&big),
        PeekResult::Done(Peeked::Invalid(PeekInvalid::HeadersTooLong))
    );
}

#[test]
fn neither_tls_nor_http_is_unknown() {
    // SSH banner, random bytes, lowercase method: unknown, not invalid.
    assert_eq!(
        peek(b"SSH-2.0-OpenSSH\r\n"),
        PeekResult::Done(Peeked::Unknown)
    );
    assert_eq!(peek(&[0x00, 0x01, 0x02]), PeekResult::Done(Peeked::Unknown));
    assert_eq!(
        peek(b"get / HTTP/1.1\r\n\r\n"),
        PeekResult::Done(Peeked::Unknown)
    );
    // A spaced first line that cannot parse is malformed, whether or
    // not the headers have arrived yet.
    assert_eq!(
        peek(b"GET  HTTP/1.1\r\n"),
        PeekResult::Done(Peeked::Invalid(PeekInvalid::BadHttp))
    );
    // A well-shaped first line waits for its headers.
    assert!(matches!(
        peek(b"GET / HTTP/1.1\r\n"),
        PeekResult::NeedMore(_)
    ));
}

#[test]
fn framing_heads_carry_lengths_and_tokens() {
    let (head, used) =
        parse_request_head(b"POST /a HTTP/1.1\r\nHost: h.test\r\nContent-Length: 12\r\n\r\n")
            .expect("parses")
            .expect("complete");
    assert_eq!(head.method, "POST");
    assert_eq!(head.target, "/a");
    assert_eq!(head.host.as_deref(), Some("h.test"));
    assert_eq!(head.content_length, Some(12));
    assert!(!head.chunked);
    assert!(!head.connection_close);
    assert_eq!(used, 54);
    let (head, _) =
        parse_request_head(b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n")
            .expect("parses")
            .expect("complete");
    assert!(head.chunked);
    assert!(!head.connection_close);
    assert_eq!(head.upgrade.as_deref(), Some("websocket"));
    // Unterminated heads want more; over-cap heads refuse.
    assert!(parse_request_head(b"GET / HTTP/1.1\r\nHost: a")
        .expect("reads")
        .is_none());
    let mut big = b"GET / HTTP/1.1\r\n".to_vec();
    big.resize(big.len() + MAX_HTTP_HEADERS, b'x');
    assert_eq!(
        parse_request_head(&big).expect_err("too long"),
        PeekInvalid::HeadersTooLong
    );
}

#[test]
fn framing_rejects_smuggling_shapes() {
    for raw in [
        // Duplicate and non-numeric lengths.
        "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 1x\r\n\r\n",
        // Length plus encoding; non-chunked encodings.
        "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        // Duplicate hosts and obs-fold, like the peek.
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n",
    ] {
        assert_eq!(
            parse_request_head(raw.as_bytes()).expect_err(raw),
            PeekInvalid::BadHttp
        );
    }
}

#[test]
fn response_heads_frame_status_and_length() {
    let (head, used) = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
        .expect("parses")
        .expect("complete");
    assert_eq!(head.status, 200);
    assert_eq!(head.content_length, Some(4));
    assert_eq!(used, 38);
    let (head, _) = parse_response_head(b"HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\n\r\n")
        .expect("parses")
        .expect("complete");
    assert_eq!(head.status, 101);
    assert!(parse_response_head(b"HTTP/1.1 200\r\n\r\n").is_err());
    assert!(parse_response_head(b"NOTASTATUS\r\n\r\n").is_err());
    assert!(parse_response_head(b"HTTP/1.1 200 OK\r\n")
        .expect("reads")
        .is_none());
}
