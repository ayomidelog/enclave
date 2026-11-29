//! Request quotas must stay exact when many projects race the same catalog.

use std::sync::{Arc, Barrier};

use enclave::project::{ProjectCatalog, ProjectQuotas};

#[test]
#[ignore = "stress test exercising concurrent quota admission"]
fn project_request_quota_is_exact_under_concurrency() {
    let state = std::env::temp_dir().join(format!(
        "enclave-stress-project-quota-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(&state).expect("create state dir");
    let catalog = Arc::new(ProjectCatalog::load(&state).expect("load catalog"));
    catalog
        .create(
            "alpha",
            ProjectQuotas {
                max_requests_per_minute: Some(100),
                ..ProjectQuotas::default()
            },
            Some(0),
        )
        .expect("create project");

    let threads = 20;
    let attempts = 20;
    let barrier = Arc::new(Barrier::new(threads));
    let handles = (0..threads)
        .map(|_| {
            let catalog = Arc::clone(&catalog);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                (0..attempts)
                    .filter(|_| catalog.check_request("alpha"))
                    .count()
            })
        })
        .collect::<Vec<_>>();
    let admitted: usize = handles
        .into_iter()
        .map(|handle| handle.join().expect("quota thread"))
        .sum();

    assert_eq!(admitted, 100);
    assert_eq!(catalog.total_requests("alpha"), 100);
    let _ = std::fs::remove_dir_all(state);
}
