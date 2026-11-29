use super::*;

#[test]
fn leases_block_the_matching_teardown_and_expire() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(LeaseRequest {
        uid: 1000,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: Some("app".into()),
        },
        holder: "run-1".into(),
        ttl: Some(Duration::from_millis(50)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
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
    let lease = manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
        },
        holder: "test".into(),
        ttl: Some(Duration::from_millis(30)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    std::thread::sleep(Duration::from_millis(20));
    assert!(manager
        .renew_for(&lease.lease_id, crate::project::DEFAULT_PROJECT)
        .is_some());
    std::thread::sleep(Duration::from_millis(20));
    assert!(manager.expire().is_empty());
    assert!(manager.release(&lease.lease_id).is_some());
}

#[test]
fn listing_does_not_discard_an_expired_lease_before_release_policy_runs() {
    let manager = LeaseManager::default();
    manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: Some("app".into()),
        },
        holder: "expiry".into(),
        ttl: Some(Duration::from_millis(10)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    std::thread::sleep(Duration::from_millis(40));
    assert!(manager.list().is_empty());
    assert_eq!(manager.expire().len(), 1);
}

#[test]
fn a_connection_bound_lease_ignores_ttl_until_it_is_released() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: Some("app".into()),
        },
        holder: "bound".into(),
        ttl: Some(Duration::from_millis(10)),
        on_release: OnRelease::default(),
        connection_bound: true,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(manager.list().len(), 1);
    assert!(manager.expire().is_empty());
    assert!(manager.blocking_lease(Some("demo"), Some("app")).is_some());
    assert!(manager.release(&lease.lease_id).is_some());
}

#[test]
fn lease_operations_are_scoped_to_the_owning_project() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: Some("app".into()),
        },
        holder: "cross-project".into(),
        ttl: Some(Duration::from_secs(60)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: "alpha".to_string(),
    });
    assert!(manager.renew_for(&lease.lease_id, "default").is_none());
    assert!(manager.release_for(&lease.lease_id, "default").is_none());
    assert_eq!(manager.list_for("alpha").len(), 1);
    assert!(manager.renew_for(&lease.lease_id, "alpha").is_some());
    assert!(manager.release_for(&lease.lease_id, "alpha").is_some());
    assert!(manager.list_for("alpha").is_empty());
}
