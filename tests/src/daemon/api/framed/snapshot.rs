use super::*;

fn unique_session(label: &str) -> String {
    format!(
        "ut-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    )
}

#[test]
fn chunks_must_arrive_at_the_expected_offset() {
    let session = unique_session("offset");
    let received = push_chunk(session.clone(), "sb", "ws", 0, b"ab").expect("first chunk");
    assert_eq!(received, 2);
    let wrong = push_chunk(session.clone(), "sb", "ws", 5, b"cd");
    assert!(wrong.is_err(), "skipped offset must fail");
    abort_session(&session);
}

#[test]
fn sessions_are_scoped_to_one_workspace() {
    let session = unique_session("scope");
    push_chunk(session.clone(), "sb", "ws", 0, b"ab").expect("first chunk");
    let other = push_chunk(session.clone(), "sb", "other", 2, b"cd");
    assert!(other.is_err(), "cross-workspace chunk must fail");
    abort_session(&session);
}

#[test]
fn take_removes_the_session() {
    let session = unique_session("take");
    push_chunk(session.clone(), "sb", "ws", 0, b"ab").expect("chunk");
    let bytes = take_session(&session, "sb", "ws").expect("take");
    assert_eq!(bytes, b"ab");
    assert!(take_session(&session, "sb", "ws").is_err());
}
