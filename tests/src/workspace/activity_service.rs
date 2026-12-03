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
