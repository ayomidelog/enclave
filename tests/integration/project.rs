//! Dedicated project daemons and their socket selection.

use std::process::Command;

use super::support::{enclave_binary, root_only, state_dir};

#[test]
#[ignore = "requires root privileges and a host that can run the daemon"]
fn projects_get_separate_state_and_sockets() {
    if !root_only() {
        return;
    }
    let home = state_dir("enclave-int-projects");
    run(&home, &["project", "create", "alpha"]).expect("create alpha");
    run(&home, &["project", "create", "beta"]).expect("create beta");
    run(&home, &["project", "start", "alpha"]).expect("start alpha");
    run(&home, &["project", "start", "beta"]).expect("start beta");

    let status = run(&home, &["--project", "alpha", "daemon", "status"]).expect("status");
    assert!(status.contains("alpha/manager.sock"), "{status}");
    let list = run(&home, &["project", "list"]).expect("list");
    assert!(list.contains("alpha"), "{list}");
    assert!(list.contains("beta"), "{list}");
    assert!(home.join("alpha/state").is_dir());
    assert!(home.join("beta/state").is_dir());
    assert_ne!(
        home.join("alpha/manager.sock"),
        home.join("beta/manager.sock")
    );

    run(&home, &["project", "shutdown", "alpha"]).expect("shutdown");
    run(&home, &["project", "shutdown", "beta"]).expect("shutdown beta");
    run(&home, &["project", "destroy", "alpha"]).expect("destroy");
    let list = run(&home, &["project", "list"]).expect("list");
    assert!(!list.contains("alpha"), "{list}");
    assert!(list.contains("beta"), "{list}");

    run(&home, &["project", "destroy", "beta"]).expect("destroy beta");
    let _ = std::fs::remove_dir_all(home);
}

fn run(home: &std::path::Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new(enclave_binary())
        .env("ENCLAVE_PROJECT_HOME", home)
        .args(args)
        .output()
        .map_err(|error| error.to_string())?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if output.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}
