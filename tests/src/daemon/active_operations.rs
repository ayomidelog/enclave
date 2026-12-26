use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::*;

#[test]
fn a_running_operation_is_reported_until_its_guard_drops() {
    let active = Arc::new(ActiveOperations::default());
    assert!(active.in_flight().is_empty());

    let guard = active.begin("op-1", "workspace.start", "sb/ws", "default", 1000, false);
    let in_flight = active.in_flight();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(in_flight[0].id, "op-1");
    assert_eq!(in_flight[0].action, "workspace.start");
    assert_eq!(in_flight[0].target, "sb/ws");
    assert_eq!(in_flight[0].project, "default");
    assert_eq!(in_flight[0].actor_uid, 1000);

    drop(guard);
    assert!(active.in_flight().is_empty());
}

#[test]
fn draining_an_idle_registry_returns_at_once() {
    let active = Arc::new(ActiveOperations::default());
    let started = std::time::Instant::now();
    let remaining = active.wait_for_drain(Duration::from_secs(30));
    assert!(remaining.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "an idle registry must not wait for the whole grace period"
    );
}

#[test]
fn draining_reports_the_operations_that_outlive_the_grace_period() {
    let active = Arc::new(ActiveOperations::default());
    let guard = active.begin("op-slow", "workspace.stop", "sb/ws", "default", 1000, false);

    let started = std::time::Instant::now();
    let remaining = active.wait_for_drain(Duration::from_millis(50));
    let elapsed = started.elapsed();

    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, "op-slow");
    assert!(
        elapsed >= Duration::from_millis(45),
        "the wait should use the grace period before giving up: {elapsed:?}"
    );
    drop(guard);
}

#[test]
fn draining_returns_as_soon_as_the_last_operation_finishes() {
    let active = Arc::new(ActiveOperations::default());
    let guard = active.begin(
        "op-quick",
        "workspace.start",
        "sb/ws",
        "default",
        1000,
        false,
    );

    let finisher = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        drop(guard);
    });

    let started = std::time::Instant::now();
    let remaining = active.wait_for_drain(Duration::from_secs(30));
    let elapsed = started.elapsed();

    assert!(remaining.is_empty());
    assert!(
        elapsed < Duration::from_secs(5),
        "the wait should end with the operation, not the grace period: {elapsed:?}"
    );
    finisher.join().expect("finisher thread");
}

#[test]
fn a_described_operation_carries_the_fields_a_report_needs() {
    let active = Arc::new(ActiveOperations::default());
    let guard = active.begin("op-2", "sandbox.destroy", "sb", "default", 1000, false);
    let described = active.in_flight()[0].describe();
    assert_eq!(described["operation_id"], "op-2");
    assert_eq!(described["action"], "sandbox.destroy");
    assert_eq!(described["target"], "sb");
    assert_eq!(described["project"], "default");
    assert!(described["elapsed_secs"].is_u64());
    drop(guard);
}

#[test]
fn streams_do_not_count_as_lifecycle_work_the_reconciler_waits_for() {
    let active = Arc::new(ActiveOperations::default());
    assert!(!active.lifecycle_in_flight());

    // An exec stream is in flight for as long as its command runs. The
    // reconciler used to skip every tick while one was registered, so a
    // long-lived stream starved reconciliation indefinitely.
    let stream = active.begin(
        "op-stream",
        "workspace.exec.stream",
        "sb/ws",
        "default",
        1000,
        true,
    );
    assert!(!active.lifecycle_in_flight());
    assert!(active.in_flight()[0].is_stream());

    let lifecycle = active.begin(
        "op-start",
        "workspace.start",
        "sb/ws",
        "default",
        1000,
        false,
    );
    assert!(active.lifecycle_in_flight());

    drop(lifecycle);
    assert!(!active.lifecycle_in_flight());
    drop(stream);
    assert!(active.in_flight().is_empty());
}

#[test]
fn a_requested_cancel_is_visible_to_the_operations_watchers() {
    let active = Arc::new(ActiveOperations::default());
    let guard = active.begin(
        "op-cancel",
        "workspace.exec.stream",
        "sb/ws",
        "default",
        1000,
        true,
    );
    assert!(!active
        .get("op-cancel")
        .expect("registered")
        .cancel_requested());
    assert!(active.request_cancel("op-cancel"));
    assert!(
        active
            .get("op-cancel")
            .expect("registered")
            .cancel_requested(),
        "the exec stream watchdog polls this flag to cancel its command"
    );
    drop(guard);
}

#[test]
fn removal_wait_wakes_on_completion_and_lapses_otherwise() {
    let active = Arc::new(ActiveOperations::default());
    let guard = active.begin("op-w", "workspace.start", "ws", "default", 1000, false);
    let waiter = Arc::clone(&active);
    let woken = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&woken);
    let handle = thread::spawn(move || {
        waiter.wait_for_removal("op-w", Duration::from_secs(10));
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    thread::sleep(Duration::from_millis(50));
    assert!(!woken.load(std::sync::atomic::Ordering::SeqCst));
    drop(guard);
    handle.join().expect("waiter joins");
    assert!(woken.load(std::sync::atomic::Ordering::SeqCst));
    // Unknown ids return at once; the caller re-checks the record
    // file itself instead of spinning on the registry.
    let start = std::time::Instant::now();
    active.wait_for_removal("op-absent", Duration::from_millis(100));
    assert!(start.elapsed() < Duration::from_secs(5));
}
