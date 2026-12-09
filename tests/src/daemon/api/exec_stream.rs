use super::*;

#[test]
fn control_signals_accept_names_and_numbers() {
    assert_eq!(parse_signal("TERM"), Some(libc::SIGTERM));
    assert_eq!(parse_signal("SIGINT"), Some(libc::SIGINT));
    assert_eq!(parse_signal("sigterm"), Some(libc::SIGTERM));
    assert_eq!(parse_signal("15"), Some(libc::SIGTERM));
    assert_eq!(parse_signal("nonsense"), None);
}

#[test]
fn control_signals_match_the_processes_allowlist() {
    // STOP/CONT join; QUIT and off-list numbers refuse. Both entry
    // points share the one policy, so this table cannot drift.
    assert_eq!(parse_signal("STOP"), Some(libc::SIGSTOP));
    assert_eq!(parse_signal("CONT"), Some(libc::SIGCONT));
    assert_eq!(parse_signal("QUIT"), None);
    assert_eq!(parse_signal("11"), None);
    assert_eq!(parse_signal("0"), None);
    assert_eq!(parse_signal("64"), None);
}

#[test]
fn argv_requires_a_non_empty_string_array() {
    assert!(parse_argv(&json!({})).is_err());
    assert!(parse_argv(&json!({ "argv": [] })).is_err());
    assert!(parse_argv(&json!({ "argv": [1] })).is_err());
    assert_eq!(
        parse_argv(&json!({ "argv": ["true"] })).expect("argv"),
        vec!["true".to_string()]
    );
}
