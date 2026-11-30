//! Sandbox and workspace lifecycle baselines.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use enclave::sandbox::{
    create_sandbox, destroy_sandbox, sandbox_status, start_sandbox, stop_sandbox, BootstrapMethod,
    RootfsTier,
};

use enclave::workspace::{
    create_workspace, destroy_workspace, exec_workspace_command, start_workspace, stop_workspace,
    WorkspaceLimits, WorkspaceStatus,
};

use super::support::{is_mountpoint, prepare_cached_rootfs, root_only, state_dir};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn sandbox_lifecycle_create_start_stop_destroy() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-sandbox");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    assert!(Path::new(&sandbox.rootfs_path).exists());

    // The base-image tier is a durable choice made at creation, not something the
    // daemon observes: a shared overlay and a private copy have the same shape on
    // disk, and the overlay is mounted only while the sandbox is running. A tier
    // that were probed would therefore read differently before and after a start,
    // which is what the check below rules out.
    let before_start = sandbox_status(&state, &sandbox.id).expect("read status");
    assert_eq!(before_start.rootfs_tier, RootfsTier::SharedOverlay);
    let base = before_start
        .rootfs_lower_path
        .as_deref()
        .expect("a shared-overlay sandbox names its shared base");
    assert!(
        Path::new(base).starts_with(state.join("sandboxes").join("rootfs-cache")),
        "the shared base {base} is not the cached rootfs the sandbox was created from"
    );
    assert!(!Path::new(base).starts_with(&sandbox.sandbox_path));

    let started = start_sandbox(&state, &sandbox.id).expect("start sandbox");
    assert!(Path::new(&started.mounted_rootfs_path).exists());
    assert_eq!(
        sandbox_status(&state, &sandbox.id)
            .expect("read status while running")
            .rootfs_tier,
        before_start.rootfs_tier,
        "the base-image tier must not change when the sandbox starts"
    );

    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    assert_eq!(
        sandbox_status(&state, &sandbox.id)
            .expect("read status while stopped")
            .rootfs_tier,
        before_start.rootfs_tier,
        "the base-image tier must not change when the sandbox stops"
    );
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}

/// A sandbox whose rootfs bind mount is missing must not hand a workspace an
/// empty root.
///
/// The bind mount the session receives is host state, and the registry cannot
/// show whether it is present: a stop/start cycle or an interrupted teardown can
/// leave the sandbox recorded as running with no rootfs mounted. Before the
/// pre-flight existed the workspace started against an empty directory and was
/// still reported as running, which is a silent failure rather than a reported
/// one.
#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn workspace_start_repairs_a_missing_sandbox_rootfs_mount() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-rootfs-bind");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-rootfs-bind-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    let running = start_sandbox(&state, &sandbox.id).expect("start sandbox");
    let workspace = create_workspace(&state, &sandbox.id, "dev", WorkspaceLimits::default())
        .expect("create workspace");

    // Detach the bind mount the daemon owns, leaving the sandbox recorded as
    // running with no root filesystem attached.
    let mounted_rootfs = std::ffi::CString::new(running.mounted_rootfs_path.as_str())
        .expect("rootfs path has no interior nul");
    let rc = unsafe { libc::umount2(mounted_rootfs.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "detaching the sandbox rootfs bind failed: {}",
        std::io::Error::last_os_error()
    );
    assert!(
        !is_mountpoint(&running.mounted_rootfs_path),
        "the bind mount must be gone before the workspace start"
    );

    let started = start_workspace(&state, &sandbox.id, &workspace.id).expect("start workspace");
    assert_eq!(started.status, WorkspaceStatus::Running);
    assert!(
        is_mountpoint(&running.mounted_rootfs_path),
        "the pre-flight must restore the sandbox rootfs bind mount"
    );

    // The workspace must see the sandbox rootfs rather than an empty directory.
    let result = exec_workspace_command(
        &state,
        &sandbox.id,
        &workspace.id,
        "/",
        &[
            "sh".to_string(),
            "-c".to_string(),
            "test -x /bin/sh && test -d /usr && echo rootfs-ok".to_string(),
        ],
    )
    .expect("execute the workspace rootfs probe");
    assert_eq!(
        result.exit_code, 0,
        "stdout={} stderr={}",
        result.stdout, result.stderr
    );
    assert!(
        result.stdout.contains("rootfs-ok"),
        "stdout={}",
        result.stdout
    );

    // The sandbox cgroup cannot be removed while a workspace cgroup sits under
    // it, so the workspace goes first.
    destroy_workspace(&state, &sandbox.id, &workspace.id).expect("destroy workspace");
    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn workspace_lifecycle_create_start_stop_destroy() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-workspace");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-workspace-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    start_sandbox(&state, &sandbox.id).expect("start sandbox");

    let workspace = create_workspace(&state, &sandbox.id, "dev", WorkspaceLimits::default())
        .expect("create workspace");
    let start_started = Instant::now();
    let started = start_workspace(&state, &sandbox.id, &workspace.id).expect("start workspace");
    println!(
        "benchmark=workspace_start_warm elapsed_seconds={:.6}",
        start_started.elapsed().as_secs_f64()
    );
    let exec_started = Instant::now();
    for _ in 0..3 {
        let result = exec_workspace_command(
            &state,
            &sandbox.id,
            &workspace.id,
            "/home",
            &["sh".into(), "-c".into(), "exit 0".into()],
        )
        .expect("persistent workspace exec should succeed");
        assert_eq!(
            result.exit_code, 0,
            "stdout={} stderr={}",
            result.stdout, result.stderr
        );
    }
    println!(
        "benchmark=workspace_exec_persistent iterations=3 elapsed_seconds={:.6} average_seconds={:.6}",
        exec_started.elapsed().as_secs_f64(),
        exec_started.elapsed().as_secs_f64() / 3.0
    );
    let runtime_pid = started.runtime_pid.expect("runtime pid should be set");
    let mountinfo = std::fs::read_to_string(format!("/proc/{runtime_pid}/mountinfo"))
        .expect("read the workspace mount namespace");
    assert!(
        mountinfo.lines().all(|line| !line.contains(" shared:")),
        "the workspace mount tree must be private before it mounts anything"
    );
    let route_table = Command::new("nsenter")
        .arg("--net")
        .arg("--target")
        .arg(runtime_pid.to_string())
        .arg("--")
        .arg("ip")
        .arg("route")
        .arg("show")
        .arg("default")
        .output()
        .expect("inspect workspace default route");
    assert!(
        route_table.status.success(),
        "nsenter ip route show default failed: {}",
        String::from_utf8_lossy(&route_table.stderr)
    );
    let route_stdout = String::from_utf8_lossy(&route_table.stdout);
    assert!(
        route_stdout
            .lines()
            .any(|line| line.contains("default") && line.contains("dev eth0")),
        "workspace must have a default route on eth0; got:\n{}",
        route_stdout
    );

    stop_workspace(&state, &sandbox.id, &workspace.id).expect("stop workspace");
    destroy_workspace(&state, &sandbox.id, &workspace.id).expect("destroy workspace");
    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}
