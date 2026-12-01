use std::fs;
use std::time::Duration;

use crate::daemon::events::EventBroker;

use super::*;

#[test]
fn emits_limit_events_only_for_new_counts() {
    let root =
        std::env::temp_dir().join(format!("enclave-resource-limits-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&root).expect("cgroup directory");
    write_events(&root, 0, 0, 0);
    fs::write(root.join("memory.max"), "1024\n").expect("memory max");
    fs::write(root.join("memory.current"), "256\n").expect("memory current");
    fs::write(root.join("pids.max"), "8\n").expect("pids max");
    fs::write(root.join("pids.current"), "2\n").expect("pids current");

    let broker = EventBroker::new();
    let tracker = ResourceLimitTracker::default();
    tracker.observe_at(&broker, "default", "sandbox", "workspace", &root);
    assert_eq!(broker.len(), 0, "the first read is only a baseline");

    write_events(&root, 1, 1, 1);
    tracker.observe_at(&broker, "default", "sandbox", "workspace", &root);
    let batch = broker.wait_after(0, Duration::ZERO);
    assert_eq!(batch.events.len(), 3);
    assert!(batch
        .events
        .iter()
        .all(|event| event.event_type == enclave_protocol::EventType::ResourceLimitHit));
    let resources = batch
        .events
        .iter()
        .map(|event| event.data["resource"].as_str().expect("resource"))
        .collect::<Vec<_>>();
    assert_eq!(resources, ["memory", "memory", "pids"]);

    tracker.observe_at(&broker, "default", "sandbox", "workspace", &root);
    assert_eq!(broker.len(), 3, "unchanged counters must not repeat");

    let _ = fs::remove_dir_all(root);
}

fn write_events(root: &std::path::Path, oom: u64, oom_kill: u64, pids_max: u64) {
    fs::write(
        root.join("memory.events"),
        format!("low 0\nhigh 0\nmax 0\noom {oom}\noom_kill {oom_kill}\n"),
    )
    .expect("memory events");
    fs::write(root.join("pids.events"), format!("max {pids_max}\n")).expect("pids events");
}
