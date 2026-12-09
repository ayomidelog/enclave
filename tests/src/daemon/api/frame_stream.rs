use super::*;
use std::time::Duration;

#[test]
fn credit_blocks_until_a_window_grant_and_closes_waiters() {
    let flow = Arc::new(FlowControl::new());
    let first = Arc::clone(&flow);
    let granted = std::thread::spawn(move || first.acquire(INITIAL_CREDIT_BYTES + 1));
    std::thread::sleep(Duration::from_millis(50));
    assert!(!granted.is_finished());
    flow.grant(1);
    assert!(granted.join().expect("grant thread"));

    let blocked = Arc::clone(&flow);
    let waiting = std::thread::spawn(move || blocked.acquire(INITIAL_CREDIT_BYTES));
    std::thread::sleep(Duration::from_millis(50));
    flow.close();
    assert!(!waiting.join().expect("close thread"));
}

#[test]
fn window_payload_is_a_big_endian_credit() {
    assert_eq!(parse_window(&[0, 0, 0, 64]), Some(64));
    assert_eq!(parse_window(&[1]), None);
}
