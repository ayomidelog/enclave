//! Snapshotting a workspace's filesystem and restoring it.
//!
//! A snapshot is only worth having if a restore puts the filesystem back the way
//! it was, so these tests check the contents after a restore rather than only that
//! the commands reported success.

use std::fs;
use std::path::Path;

use enclave::sandbox::{
    create_sandbox, destroy_sandbox, start_sandbox, stop_sandbox, BootstrapMethod,
};
use enclave::workspace::{
    create_workspace, create_workspace_snapshot, create_workspace_snapshot_with_options,
    destroy_workspace, export_workspace_snapshot_archive, gc_workspace_snapshots,
    import_workspace_snapshot_archive, list_workspace_snapshots, restore_workspace_snapshot,
    start_workspace, stop_workspace, SnapshotOptions, WorkspaceLimits,
};

use super::support::{prepare_cached_rootfs, root_only, state_dir};

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn snapshot_restore_recovers_filesystem_state() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-snapshot");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-snapshot-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    start_sandbox(&state, &sandbox.id).expect("start sandbox");

    let workspace = create_workspace(&state, &sandbox.id, "ws", WorkspaceLimits::default())
        .expect("create workspace");

    fs::write(
        Path::new(&workspace.filesystem_path).join("state.txt"),
        "before",
    )
    .expect("seed file");
    create_workspace_snapshot(&state, &sandbox.id, &workspace.id, Some("snap1"))
        .expect("create snapshot");

    fs::write(
        Path::new(&workspace.filesystem_path).join("state.txt"),
        "after",
    )
    .expect("mutate");
    restore_workspace_snapshot(&state, &sandbox.id, &workspace.id, "snap1").expect("restore");

    let restored = fs::read_to_string(Path::new(&workspace.filesystem_path).join("state.txt"))
        .expect("read restored file");
    assert_eq!(restored, "before");

    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "requires root privileges, namespace/mount support, and loopback ext4 mounts"]
fn snapshot_restore_recovers_quota_backed_workspace_state() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-snapshot-disk-quota");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-snapshot-quota-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    start_sandbox(&state, &sandbox.id).expect("start sandbox");

    let limits = WorkspaceLimits {
        disk_bytes: Some(64 * 1024 * 1024),
        ..WorkspaceLimits::default()
    };
    let workspace =
        create_workspace(&state, &sandbox.id, "quota-snap", limits).expect("create workspace");

    fs::write(
        Path::new(&workspace.filesystem_path).join("state.txt"),
        "before",
    )
    .expect("seed file");
    create_workspace_snapshot(&state, &sandbox.id, &workspace.id, Some("snap1"))
        .expect("create snapshot");

    fs::write(
        Path::new(&workspace.filesystem_path).join("state.txt"),
        "after",
    )
    .expect("mutate");
    restore_workspace_snapshot(&state, &sandbox.id, &workspace.id, "snap1").expect("restore");

    start_workspace(&state, &sandbox.id, &workspace.id).expect("start workspace");
    let restored = fs::read_to_string(Path::new(&workspace.filesystem_path).join("state.txt"))
        .expect("read restored file");
    assert_eq!(restored, "before");

    stop_workspace(&state, &sandbox.id, &workspace.id).expect("stop workspace");
    destroy_workspace(&state, &sandbox.id, &workspace.id).expect("destroy workspace");
    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn snapshot_labels_keep_and_ttl_drive_garbage_collection() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-snapshot-retention");
    prepare_cached_rootfs(&state, "bookworm");
    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-snapshot-retention-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    start_sandbox(&state, &sandbox.id).expect("start sandbox");
    let workspace = create_workspace(&state, &sandbox.id, "ws", WorkspaceLimits::default())
        .expect("create workspace");

    let mut labels = std::collections::BTreeMap::new();
    labels.insert("suite".to_string(), "ci".to_string());
    let pinned = create_workspace_snapshot_with_options(
        &state,
        &sandbox.id,
        &workspace.id,
        Some("pinned"),
        SnapshotOptions {
            labels: labels.clone(),
            keep: true,
            ttl_secs: Some(1),
            quiesce: false,
        },
    )
    .expect("pinned snapshot");
    assert_eq!(pinned.labels, labels);
    assert!(pinned.keep);
    assert_eq!(pinned.ttl_secs, Some(1));
    create_workspace_snapshot_with_options(
        &state,
        &sandbox.id,
        &workspace.id,
        Some("expiring"),
        SnapshotOptions {
            ttl_secs: Some(1),
            ..SnapshotOptions::default()
        },
    )
    .expect("expiring snapshot");

    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let removed = gc_workspace_snapshots(&state, &sandbox.id, &workspace.id, 10, None)
        .expect("ttl garbage collection");
    assert!(
        removed.iter().any(|snapshot| snapshot.name == "expiring"),
        "{removed:?}"
    );
    assert!(
        !removed.iter().any(|snapshot| snapshot.name == "pinned"),
        "keep pins must survive expiry: {removed:?}"
    );

    for name in ["a", "b", "c"] {
        create_workspace_snapshot(&state, &sandbox.id, &workspace.id, Some(name))
            .expect("counted snapshot");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let removed = gc_workspace_snapshots(&state, &sandbox.id, &workspace.id, 1, None)
        .expect("count garbage collection");
    let mut removed_names = removed
        .iter()
        .map(|snapshot| snapshot.name.as_str())
        .collect::<Vec<_>>();
    removed_names.sort();
    assert_eq!(removed_names, vec!["a", "b"], "{removed:?}");
    let listed =
        list_workspace_snapshots(&state, &sandbox.id, &workspace.id).expect("list snapshots");
    assert!(listed.iter().any(|snapshot| snapshot.name == "pinned"));
    assert!(listed.iter().any(|snapshot| snapshot.name == "c"));

    stop_workspace(&state, &sandbox.id, &workspace.id).expect("stop workspace");
    destroy_workspace(&state, &sandbox.id, &workspace.id).expect("destroy workspace");
    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn snapshot_export_import_roundtrip_verifies_and_measures() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-snapshot-archive");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-snapshot-archive-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    start_sandbox(&state, &sandbox.id).expect("start sandbox");

    let workspace = create_workspace(&state, &sandbox.id, "ws", WorkspaceLimits::default())
        .expect("create workspace");

    fs::write(
        Path::new(&workspace.filesystem_path).join("shared.txt"),
        "shared-content",
    )
    .expect("seed file");
    create_workspace_snapshot(&state, &sandbox.id, &workspace.id, Some("s1"))
        .expect("first snapshot");
    fs::write(
        Path::new(&workspace.filesystem_path).join("unique.txt"),
        "unique-content",
    )
    .expect("second file");
    create_workspace_snapshot(&state, &sandbox.id, &workspace.id, Some("s2"))
        .expect("second snapshot");

    let listed = list_workspace_snapshots(&state, &sandbox.id, &workspace.id).expect("list");
    let first = listed.iter().find(|entry| entry.name == "s1").expect("s1");
    let second = listed.iter().find(|entry| entry.name == "s2").expect("s2");
    assert_eq!(first.total_bytes, Some(14));
    assert_eq!(first.shared_bytes, Some(14));
    assert_eq!(first.unique_bytes, Some(0));
    assert_eq!(second.total_bytes, Some(28));
    assert_eq!(second.shared_bytes, Some(14));
    assert_eq!(second.unique_bytes, Some(14));

    let archive = state.join("s1.tar.gz");
    export_workspace_snapshot_archive(&state, &sandbox.id, &workspace.id, "s1", &archive)
        .expect("export");

    import_workspace_snapshot_archive(
        &state,
        &sandbox.id,
        &workspace.id,
        &archive,
        Some("copy"),
        false,
    )
    .expect("import");
    let listed = list_workspace_snapshots(&state, &sandbox.id, &workspace.id).expect("relist");
    assert!(listed.iter().any(|entry| entry.name == "copy"));

    let tamper = state.join("tamper");
    fs::create_dir_all(&tamper).expect("tamper dir");
    let status = std::process::Command::new("tar")
        .args(["-xf"])
        .arg(&archive)
        .args(["-C"])
        .arg(&tamper)
        .status()
        .expect("extract");
    assert!(status.success());
    fs::write(tamper.join("s1/fs/shared.txt"), "tampered-content").expect("tamper");
    let evil = state.join("evil.tar.gz");
    let status = std::process::Command::new("tar")
        .args(["-czf"])
        .arg(&evil)
        .args(["-C"])
        .arg(&tamper)
        .arg("s1")
        .status()
        .expect("repack");
    assert!(status.success());
    import_workspace_snapshot_archive(
        &state,
        &sandbox.id,
        &workspace.id,
        &evil,
        Some("evil"),
        false,
    )
    .expect_err("a tampered archive must fail verification");

    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn snapshot_restore_seeds_another_workspace_with_compatibility_checks() {
    if !root_only() {
        return;
    }

    let state = state_dir("enclave-int-snapshot-seed");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-snapshot-seed-sandbox",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    start_sandbox(&state, &sandbox.id).expect("start sandbox");

    let donor = create_workspace(&state, &sandbox.id, "donor", WorkspaceLimits::default())
        .expect("create donor");
    let recipient = create_workspace(&state, &sandbox.id, "recipient", WorkspaceLimits::default())
        .expect("create recipient");

    fs::write(
        Path::new(&donor.filesystem_path).join("seed.txt"),
        "seed-content",
    )
    .expect("seed file");
    create_workspace_snapshot(&state, &sandbox.id, &donor.id, Some("seed1"))
        .expect("donor snapshot");

    enclave::workspace::restore_workspace_snapshot_from(
        &state,
        &sandbox.id,
        &recipient.id,
        "seed1",
        &sandbox.id,
        &donor.id,
    )
    .expect("seed recipient");
    let seeded = fs::read_to_string(Path::new(&recipient.filesystem_path).join("seed.txt"))
        .expect("read seeded file");
    assert_eq!(seeded, "seed-content");

    fs::write(
        Path::new(&donor.filesystem_path).join("big.bin"),
        vec![0u8; 33 * 1024 * 1024],
    )
    .expect("big seed file");
    create_workspace_snapshot(&state, &sandbox.id, &donor.id, Some("seed2"))
        .expect("big donor snapshot");
    let tiny = create_workspace(
        &state,
        &sandbox.id,
        "tiny",
        WorkspaceLimits {
            disk_bytes: Some(32 * 1024 * 1024),
            ..WorkspaceLimits::default()
        },
    )
    .expect("create small workspace");
    let error = enclave::workspace::restore_workspace_snapshot_from(
        &state,
        &sandbox.id,
        &tiny.id,
        "seed2",
        &sandbox.id,
        &donor.id,
    )
    .expect_err("an oversized seed must fail before touching the target");
    assert!(format!("{error:#}").contains("allows"), "{error:#}");

    let other = create_sandbox(
        &state,
        "debootstrap",
        "itest-snapshot-seed-other",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create other sandbox");
    start_sandbox(&state, &other.id).expect("start other sandbox");
    fs::write(
        Path::new(&state)
            .join("sandboxes")
            .join(&other.id)
            .join("project"),
        "other",
    )
    .expect("move sandbox to another project");
    let foreign = create_workspace(&state, &other.id, "foreign", WorkspaceLimits::default())
        .expect("create foreign workspace");
    let error = enclave::workspace::restore_workspace_snapshot_from(
        &state,
        &other.id,
        &foreign.id,
        "seed1",
        &sandbox.id,
        &donor.id,
    )
    .expect_err("cross-project seeding must fail");
    assert!(
        format!("{error:#}").contains("across projects"),
        "{error:#}"
    );

    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    stop_sandbox(&state, &other.id).expect("stop other sandbox");
    destroy_sandbox(&state, &other.id).expect("destroy other sandbox");
    let _ = fs::remove_dir_all(state);
}

#[test]
#[ignore = "requires root privileges and namespace/mount support"]
fn failed_restore_leaves_the_workspace_running_and_unmodified() {
    if !root_only() {
        return;
    }
    let state = state_dir("enclave-int-snapshot-failed-restore");
    prepare_cached_rootfs(&state, "bookworm");

    let sandbox = create_sandbox(
        &state,
        "debootstrap",
        "itest-snapshot-failed-restore",
        "bookworm",
        "http://deb.debian.org/debian",
        &BootstrapMethod::CachedRootfs,
    )
    .expect("create sandbox");
    start_sandbox(&state, &sandbox.id).expect("start sandbox");

    let workspace = create_workspace(&state, &sandbox.id, "ws", WorkspaceLimits::default())
        .expect("create workspace");
    start_workspace(&state, &sandbox.id, &workspace.id).expect("start workspace");

    fs::write(
        Path::new(&workspace.filesystem_path).join("state.txt"),
        "live",
    )
    .expect("seed file");
    create_workspace_snapshot(&state, &sandbox.id, &workspace.id, Some("snap1"))
        .expect("create snapshot");

    // Corrupt the snapshot store so the restore fails while reading it.
    let metadata = enclave::workspace::workspace_metadata(&state, &sandbox.id, &workspace.id)
        .expect("metadata");
    let store = Path::new(&metadata.workspace_path).join("snapshots/snap1");
    let victim = first_regular_file(&store).expect("a file inside the snapshot");
    fs::remove_file(&victim).expect("corrupt the snapshot");

    restore_workspace_snapshot(&state, &sandbox.id, &workspace.id, "snap1")
        .expect_err("a restore from a corrupt snapshot must fail");

    let after = enclave::workspace::workspace_metadata(&state, &sandbox.id, &workspace.id)
        .expect("metadata after");
    assert_eq!(
        after.status,
        enclave::workspace::WorkspaceStatus::Running,
        "the workspace must stay running"
    );
    let content = fs::read_to_string(Path::new(&after.filesystem_path).join("state.txt"))
        .expect("read live file");
    assert_eq!(content, "live", "the live filesystem must be unmodified");

    // In-process stops are layered like the daemon's: workspaces first, since
    // stop_sandbox only releases the sandbox cgroup once it is empty.
    stop_workspace(&state, &sandbox.id, &workspace.id).expect("stop workspace");
    stop_sandbox(&state, &sandbox.id).expect("stop sandbox");
    destroy_sandbox(&state, &sandbox.id).expect("destroy sandbox");
    let _ = fs::remove_dir_all(state);
}

fn first_regular_file(dir: &Path) -> Option<std::path::PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(next).ok()?.collect();
        entries.sort_by_key(|entry| entry.as_ref().map(|entry| entry.path()).ok());
        for entry in entries.into_iter().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}
