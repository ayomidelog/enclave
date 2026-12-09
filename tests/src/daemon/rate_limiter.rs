use super::*;

#[test]
fn allows_requests_within_limit() {
    let limiter = RateLimiter::new(Duration::from_secs(60), 3);
    assert!(limiter.allow(1000, "default"));
    assert!(limiter.allow(1000, "default"));
    assert!(limiter.allow(1000, "default"));
}

#[test]
fn rejects_requests_exceeding_limit() {
    let limiter = RateLimiter::new(Duration::from_secs(60), 2);
    assert!(limiter.allow(1000, "default"));
    assert!(limiter.allow(1000, "default"));
    assert!(!limiter.allow(1000, "default"));
}

#[test]
fn tracks_projects_independently() {
    let limiter = RateLimiter::new(Duration::from_secs(60), 1);
    assert!(limiter.allow(1000, "quiet"));
    assert!(limiter.allow(1000, "noisy"));
    assert!(!limiter.allow(1000, "quiet"));
    assert!(!limiter.allow(1000, "noisy"));
}

#[test]
fn tracks_uids_independently() {
    let limiter = RateLimiter::new(Duration::from_secs(60), 1);
    assert!(limiter.allow(1000, "default"));
    assert!(limiter.allow(1001, "default"));
    assert!(!limiter.allow(1000, "default"));
    assert!(!limiter.allow(1001, "default"));
}

#[test]
fn resets_after_window_expires() {
    let limiter = RateLimiter::new(Duration::from_millis(100), 1);
    assert!(limiter.allow(1000, "default"));
    assert!(!limiter.allow(1000, "default"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(limiter.allow(1000, "default"));
}

#[test]
fn global_limit_rejects_when_total_exceeded() {
    let limiter = RateLimiter::with_global_limit(Duration::from_secs(60), 5, 3);
    assert!(limiter.allow(1000, "default"));
    assert!(limiter.allow(1001, "default"));
    assert!(limiter.allow(1002, "default"));
    assert!(!limiter.allow(1003, "default"));
}

#[test]
fn global_limit_resets_after_window() {
    let limiter = RateLimiter::with_global_limit(Duration::from_millis(100), 10, 2);
    assert!(limiter.allow(1000, "default"));
    assert!(limiter.allow(1001, "default"));
    assert!(!limiter.allow(1002, "default"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(limiter.allow(1000, "default"));
}

#[test]
fn per_uid_limit_still_enforced_with_global() {
    let limiter = RateLimiter::with_global_limit(Duration::from_secs(60), 2, 100);
    assert!(limiter.allow(1000, "default"));
    assert!(limiter.allow(1000, "default"));
    assert!(!limiter.allow(1000, "default"));
    assert!(limiter.allow(1001, "default"));
}

#[test]
fn recovers_from_poisoned_mutex() {
    let limiter = RateLimiter::new(Duration::from_secs(60), 2);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = limiter.global.lock().expect("lock global");
        panic!("poison global lock");
    }));
    assert!(limiter.allow(1000, "default"));
}

#[test]
fn per_uid_rejections_do_not_burn_global_budget() {
    // Per-uid cap 1, global cap 3: uid 1000's repeats are rejected per-uid
    // and must not consume global slots other uids need.
    let limiter = RateLimiter::with_global_limit(Duration::from_secs(60), 1, 3);
    assert!(limiter.allow(1000, "default"));
    assert!(!limiter.allow(1000, "default"));
    assert!(!limiter.allow(1000, "default"));
    assert!(
        limiter.allow(1001, "default"),
        "global budget intact for other uids"
    );
    assert!(limiter.allow(1002, "default"));
    assert!(
        !limiter.allow(1003, "default"),
        "global cap of 3 now reached"
    );
}
