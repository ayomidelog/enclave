use super::*;

#[test]
fn cpu_percent_seeds_then_reports_deltas() {
    let service = ActivityService::new();
    assert_eq!(service.cpu_percent_for_usage("sb", "ws", 1_000_000), None);
    std::thread::sleep(std::time::Duration::from_millis(5));
    let idle = service.cpu_percent_for_usage("sb", "ws", 1_000_000);
    assert_eq!(idle, Some(0.0));
    std::thread::sleep(std::time::Duration::from_millis(5));
    let busy = service.cpu_percent_for_usage("sb", "ws", 2_000_000);
    assert!(busy.is_some_and(|percent| percent > 0.0));
}

#[test]
fn cpu_percent_reseeds_when_usage_goes_backwards() {
    let service = ActivityService::new();
    assert_eq!(service.cpu_percent_for_usage("sb", "ws", 5_000_000), None);
    std::thread::sleep(std::time::Duration::from_millis(2));
    assert_eq!(service.cpu_percent_for_usage("sb", "ws", 100), None);
    std::thread::sleep(std::time::Duration::from_millis(2));
    assert!(service.cpu_percent_for_usage("sb", "ws", 200).is_some());
}

#[test]
fn cpu_baselines_do_not_grow_without_bound() {
    let service = ActivityService::new();
    for index in 0..5_000 {
        service.cpu_percent_for_usage("sb", &format!("ws-{index}"), 1_000);
    }
    let baselines = service
        .cpu_baselines
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert!(baselines.len() <= 4096, "{}", baselines.len());
}

#[test]
fn finishing_a_job_evicts_it_from_the_live_map() {
    let state_dir = std::env::temp_dir().join(format!(
        "enclave-activity-test-{}-finish",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).unwrap();
    let mut job = crate::workspace::jobs::JobRecord::new(
        "sb",
        "ws",
        crate::workspace::jobs::JobMode::Background,
        &["sleep".to_string()],
    );
    job.status = crate::workspace::jobs::JobStatus::Running;
    crate::workspace::jobs::persist(&state_dir, &job).unwrap();

    let service = ActivityService::new();
    service.register_job(job.clone());
    assert!(service.job(&job.id).is_some());

    let changed = service
        .finish_job(
            &state_dir,
            &job.id,
            crate::workspace::jobs::JobStatus::Exited,
            Some(0),
            None,
        )
        .unwrap();
    assert!(changed);
    assert!(service.job(&job.id).is_none());
    // The terminal outcome lives on disk, not in memory.
    let durable = crate::workspace::jobs::load(&state_dir, &job.id).unwrap();
    assert_eq!(durable.status, crate::workspace::jobs::JobStatus::Exited);

    // A second finish is a no-op: the disk record is already terminal.
    let changed = service
        .finish_job(
            &state_dir,
            &job.id,
            crate::workspace::jobs::JobStatus::Failed,
            Some(1),
            None,
        )
        .unwrap();
    assert!(!changed);
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn evicting_an_unknown_job_is_silent() {
    let service = ActivityService::new();
    service.evict_job("no-such-job");
    assert!(service.job("no-such-job").is_none());
}
