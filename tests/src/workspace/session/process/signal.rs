
use super::*;
use std::time::{Duration, Instant};

fn exited(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) != 0 }
}

#[test]
fn kill_process_tree_reaps_children_alongside_leader() {
    let mut leader = std::process::Command::new("sh")
        .arg("-c")
        .arg("sleep 120 & wait")
        .spawn()
        .expect("spawn shell");
    let root = leader.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    let children = loop {
        let children = child_pids(root);
        if !children.is_empty() || Instant::now() > deadline {
            break children;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!children.is_empty(), "expected the shell to fork a child");

    kill_process_tree(root).expect("tree kill");
    let _ = leader.wait();

    let deadline = Instant::now() + Duration::from_secs(5);
    while (!exited(root) || children.iter().any(|pid| !exited(*pid))) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(exited(root), "leader {root} still alive after tree kill");
    for pid in &children {
        assert!(exited(*pid), "child {pid} still alive after tree kill");
    }
}
