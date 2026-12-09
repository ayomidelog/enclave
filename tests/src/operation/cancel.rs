use super::super::{cancellation_requested, cancellation_token, CancellationScope};

#[test]
fn a_worker_with_the_shared_token_sees_the_request() {
    let token = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = std::thread::scope(|scope| {
        let moved = token.clone();
        scope
            .spawn(move || {
                let _scope = CancellationScope::enter(Some(moved));
                assert!(!cancellation_requested());
                // The parent's token is the same flag the worker watches.
                assert!(cancellation_token().is_some());
                cancellation_requested()
            })
            .join()
            .unwrap()
    });
    assert!(!seen);
    token.store(true, std::sync::atomic::Ordering::SeqCst);
    let seen_after = std::thread::scope(|scope| {
        let moved = token.clone();
        scope
            .spawn(move || {
                let _scope = CancellationScope::enter(Some(moved));
                cancellation_requested()
            })
            .join()
            .unwrap()
    });
    assert!(seen_after);
}

#[test]
fn leaving_the_scope_clears_the_token() {
    {
        let _scope = CancellationScope::enter(Some(std::sync::Arc::new(
            std::sync::atomic::AtomicBool::new(false),
        )));
        assert!(cancellation_token().is_some());
    }
    assert!(cancellation_token().is_none());
}
