use super::*;

#[test]
fn attribution_inserts_before_the_terminator() {
    let head = b"POST /v1/x HTTP/1.1\r\nHost: h\r\n\r\nbody";
    let stamped = inject_attribution(head, "10.0.0.9", "user").expect("terminated head stamps");
    let text = String::from_utf8(stamped).expect("utf8");
    assert!(text.contains("Enclave-Remote-Addr: 10.0.0.9\r\n"));
    assert!(text.ends_with("body"), "body must stay after the headers");
    let lf = b"POST /v1/x HTTP/1.1\nHost: h\n\nbody";
    let stamped = inject_attribution(lf, "10.0.0.9", "user").expect("LF head stamps");
    assert!(String::from_utf8(stamped).expect("utf8").ends_with("body"));
}

#[test]
fn terminator_less_heads_refuse_instead_of_corrupting() {
    assert!(inject_attribution(b"GET / HTTP/1.1", "10.0.0.9", "user").is_none());
    assert!(inject_attribution(b"", "10.0.0.9", "user").is_none());
}
