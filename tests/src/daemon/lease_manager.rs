use super::*;

#[test]
fn leases_block_the_matching_teardown_and_expire() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(LeaseRequest {
        uid: 1000,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: Some("app".into()),
            project: None,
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
            project: None,
        },
        holder: "test".into(),
        ttl: Some(Duration::from_millis(30)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    std::thread::sleep(Duration::from_millis(20));
    assert!(manager
        .renew_for(&lease.lease_id, crate::project::DEFAULT_PROJECT, None)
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
            project: None,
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
            project: None,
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
            project: None,
        },
        holder: "cross-project".into(),
        ttl: Some(Duration::from_secs(60)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: "alpha".to_string(),
    });
    assert!(manager
        .renew_for(&lease.lease_id, "default", None)
        .is_none());
    assert!(manager.release_for(&lease.lease_id, "default").is_none());
    assert_eq!(manager.list_for("alpha").len(), 1);
    assert!(manager.renew_for(&lease.lease_id, "alpha", None).is_some());
    assert!(manager.release_for(&lease.lease_id, "alpha").is_some());
    assert!(manager.list_for("alpha").is_empty());
}

#[test]
fn ttl_leases_are_best_effort_and_bound_ones_are_not() {
    let manager = LeaseManager::default();
    let ttl = manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
            project: None,
        },
        holder: "ttl".into(),
        ttl: Some(Duration::from_secs(60)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    assert!(ttl.best_effort);
    let bound = manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
            project: None,
        },
        holder: "bound".into(),
        ttl: None,
        on_release: OnRelease::default(),
        connection_bound: true,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    assert!(!bound.best_effort);
}

#[test]
fn project_leases_block_only_project_teardown() {
    let manager = LeaseManager::default();
    manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: None,
            workspace: None,
            project: Some(crate::project::DEFAULT_PROJECT.to_string()),
        },
        holder: "project".into(),
        ttl: Some(Duration::from_secs(60)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    assert!(manager
        .blocking_project_lease_in(crate::project::DEFAULT_PROJECT)
        .is_some());
    assert!(manager.blocking_project_lease_in("other").is_none());
    assert!(manager.blocking_lease(Some("demo"), None).is_none());
}

#[test]
fn leases_survive_a_restart_and_reacquire_adopts_the_handoff() {
    let dir = std::env::temp_dir().join(format!("enclave-leases-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("lease test dir");
    let target = || LeaseTarget {
        sandbox: Some("demo".into()),
        workspace: None,
        project: None,
    };
    let first = LeaseManager::open(&dir);
    first.acquire(LeaseRequest {
        uid: 0,
        target: target(),
        holder: "bound".into(),
        ttl: None,
        on_release: OnRelease::default(),
        connection_bound: true,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    drop(first);

    let second = LeaseManager::open(&dir);
    assert!(second.blocking_lease(Some("demo"), None).is_some());
    assert!(second.expire_handoff().is_empty());
    let adopted = second.acquire(LeaseRequest {
        uid: 0,
        target: target(),
        holder: "bound".into(),
        ttl: None,
        on_release: OnRelease::default(),
        connection_bound: true,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    second.release(&adopted.lease_id);
    assert!(second.blocking_lease(Some("demo"), None).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ttl_leases_keep_their_remaining_time_across_a_restart() {
    let dir = std::env::temp_dir().join(format!("enclave-leases-ttl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("lease test dir");
    let first = LeaseManager::open(&dir);
    first.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
            project: None,
        },
        holder: "ttl".into(),
        ttl: Some(Duration::from_secs(60)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    drop(first);

    let second = LeaseManager::open(&dir);
    assert!(second.blocking_lease(Some("demo"), None).is_some());
    assert_eq!(second.list().len(), 1);
    assert!(second.expire().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn handoff_expiry_releases_the_target() {
    let dir = std::env::temp_dir().join(format!("enclave-leases-handoff-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("lease test dir");
    let first = LeaseManager::open(&dir);
    first.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
            project: None,
        },
        holder: "bound".into(),
        ttl: None,
        on_release: OnRelease::default(),
        connection_bound: true,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    drop(first);

    let second = LeaseManager::open_with_handoff(&dir, Duration::from_millis(1));
    assert!(second.blocking_lease(Some("demo"), None).is_some());
    std::thread::sleep(Duration::from_millis(10));
    assert_eq!(second.expire_handoff().len(), 1);
    assert!(second.blocking_lease(Some("demo"), None).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wait_until_free_returns_on_release_and_times_out() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
            project: None,
        },
        holder: "waiter".into(),
        ttl: Some(Duration::from_secs(60)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    assert!(!manager.wait_until_free(
        crate::project::DEFAULT_PROJECT,
        Some("demo"),
        None,
        Duration::from_millis(10),
    ));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            manager.release(&lease.lease_id);
        });
        assert!(manager.wait_until_free(
            crate::project::DEFAULT_PROJECT,
            Some("demo"),
            None,
            Duration::from_secs(5),
        ));
    });
}

#[test]
fn renew_with_a_ttl_restates_the_lifetime() {
    let manager = LeaseManager::default();
    let lease = manager.acquire(LeaseRequest {
        uid: 0,
        target: LeaseTarget {
            sandbox: Some("demo".into()),
            workspace: None,
            project: None,
        },
        holder: "test".into(),
        ttl: Some(Duration::from_millis(30)),
        on_release: OnRelease::default(),
        connection_bound: false,
        project: crate::project::DEFAULT_PROJECT.to_string(),
    });
    let renewed = manager
        .renew_for(
            &lease.lease_id,
            crate::project::DEFAULT_PROJECT,
            Some(Duration::from_millis(5000)),
        )
        .expect("renew succeeds");
    assert_eq!(renewed.ttl_ms, 5000);
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        manager.expire().is_empty(),
        "the restated TTL is still live"
    );
    assert!(manager.release(&lease.lease_id).is_some());
}
