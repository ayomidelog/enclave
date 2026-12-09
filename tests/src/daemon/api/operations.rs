use super::*;

fn pair() -> (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
) {
    std::os::unix::net::UnixStream::pair().expect("socketpair")
}

#[test]
fn peer_probe_sees_close_but_not_data() {
    use std::io::Write;
    let (one, mut two) = pair();
    assert!(!peer_gone(Some(&one)));
    assert!(!peer_gone(None));
    // Pipelined bytes must not read as gone, and the probe must
    // leave them for the real reader.
    two.write_all(b"x").expect("write");
    assert!(!peer_gone(Some(&one)));
    drop(two);
    assert!(peer_gone(Some(&one)));
}
