use std::time::Duration;

use super::*;

#[test]
fn pid_parsing_accepts_only_positive_integers() {
    assert_eq!(parse_pid("1234\n"), Some(1234));
    assert_eq!(parse_pid("42"), Some(42));
    assert_eq!(parse_pid("0"), None);
    assert_eq!(parse_pid("-5"), None);
    assert_eq!(parse_pid(""), None);
    assert_eq!(parse_pid("12x4"), None);
}

#[test]
fn enclave_identity_matches_only_enclave_binaries() {
    assert!(looks_like_enclave("/usr/bin/enclave daemon run"));
    assert!(looks_like_enclave("enclave"));
    assert!(!looks_like_enclave("/bin/false"));
    assert!(!looks_like_enclave(""));
}

#[test]
fn process_identity_reads_live_processes_only() {
    let me = std::process::id();
    let identity = process_identity(me).expect("own process readable");
    assert!(!identity.is_empty());
    assert_eq!(process_identity(u32::MAX), None);
}

#[test]
fn listener_scan_finds_the_socket_owner() {
    let dir = std::env::temp_dir().join(format!("enclave-stop-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("probe.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bind probe socket");
    assert!(socket_holder_pids(&path).contains(&std::process::id()));
    // The test binary is itself an enclave binary, so the verified scan claims us.
    assert_eq!(socket_listener_pid(&path), Some(std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn probe_reports_dead_for_a_missing_socket() {
    let dir = std::env::temp_dir().join(format!("enclave-stop-test-{}", std::process::id()));
    assert_eq!(
        probe_with_timeout(&dir.join("nope.sock"), Duration::from_millis(100)),
        Liveness::Dead
    );
}

#[test]
fn probe_reports_unknown_for_a_silent_socket() {
    let dir = std::env::temp_dir().join(format!("enclave-stop-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("silent.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bind probe socket");
    // Nobody accepts: the connect succeeds but no answer ever comes.
    assert_eq!(
        probe_with_timeout(&path, Duration::from_millis(100)),
        Liveness::Unknown
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn pid_gone_treats_reuse_as_gone() {
    assert!(pid_gone(None, None));
    assert!(pid_gone(Some(u32::MAX), None));
    let me = std::process::id();
    let identity = process_identity(me).expect("own process readable");
    assert!(!pid_gone(Some(me), Some(&identity)));
    assert!(pid_gone(Some(me), Some("something else entirely")));
}
