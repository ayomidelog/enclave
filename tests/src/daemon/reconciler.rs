use super::*;

#[test]
fn reconcile_is_due_until_it_runs_then_after_the_interval() {
    let state = ReconcileState::default();
    assert!(state.due(Duration::from_secs(300)));
    assert_eq!(state.lag_ms(), None);
    state.record(0);
    assert!(!state.due(Duration::from_secs(300)));
    assert!(state.lag_ms().is_some());
    assert_eq!(state.last_repairs(), 0);
    state.record(3);
    assert_eq!(state.last_repairs(), 3);
    std::thread::sleep(Duration::from_millis(5));
    assert!(state.due(Duration::from_millis(1)));
}
