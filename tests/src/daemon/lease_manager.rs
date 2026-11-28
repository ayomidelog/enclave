use super::*;

#[test]
fn leases_block_the_matching_teardown_and_expire() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(
        1000,
        LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: Some("app".into()),
        },
        "run-1".into(),
        Some(Duration::from_millis(50)),
        OnRelease::default(),
    );
    assert!(manager.blocking_lease(Some("demo"), Some("app")).is_some());
    assert!(manager
        .blocking_lease(Some("demo"), Some("other"))
        .is_none());
    assert!(manager.blocking_lease(Some("demo"), None).is_none());
    assert_eq!(manager.list().len(), 1);
    std::thread::sleep(Duration::from_millis(120));
    assert!(manager.expire().len() == 1);
    assert!(manager.list().is_empty());
    assert!(manager.release(&lease.lease_id).is_none());
}

#[test]
fn renew_extends_a_lease() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(
        0,
        LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
        },
        "test".into(),
        Some(Duration::from_millis(30)),
        OnRelease::default(),
    );
    std::thread::sleep(Duration::from_millis(20));
    assert!(manager.renew(&lease.lease_id).is_some());
    std::thread::sleep(Duration::from_millis(20));
    assert!(manager.expire().is_empty());
    assert!(manager.release(&lease.lease_id).is_some());
}
