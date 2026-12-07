use super::*;

// The two restore paths are reached through the snapshot module, and the helper that
// clears a directory is shared with them, so the tests name it directly rather than
// relying on the parent module to re-export every internal it happens to use.
use crate::workspace::snapshot::paths::reset_path;

#[test]
fn snapshot_name_validation_blocks_traversal() {
    assert!(validate_snapshot_name("snap_123").is_ok());
    assert!(validate_snapshot_name("..").is_err());
    assert!(validate_snapshot_name("snap..evil").is_err());
    assert!(validate_snapshot_name("snap/name").is_err());
    assert!(validate_snapshot_name("snap.name").is_err());
}

#[test]
fn snapshot_name_rejects_empty() {
    assert!(validate_snapshot_name("").is_err());
}

#[test]
fn snapshot_name_rejects_too_long() {
    let long_name: String = "a".repeat(64);
    assert!(validate_snapshot_name(&long_name).is_err());
}

#[test]
fn snapshot_name_accepts_max_length() {
    let name: String = "a".repeat(63);
    assert!(validate_snapshot_name(&name).is_ok());
}

#[test]
fn snapshot_name_accepts_dashes_and_underscores() {
    assert!(validate_snapshot_name("snap-2024-01-01").is_ok());
    assert!(validate_snapshot_name("snap_backup_v2").is_ok());
    assert!(validate_snapshot_name("my-snap-123").is_ok());
}

#[test]
fn snapshot_name_rejects_special_characters() {
    assert!(validate_snapshot_name("snap name").is_err());
    assert!(validate_snapshot_name("snap@host").is_err());
    assert!(validate_snapshot_name("snap!").is_err());
    assert!(validate_snapshot_name("snap#1").is_err());
}

#[test]
fn snapshot_name_rejects_single_dot() {
    assert!(validate_snapshot_name(".").is_err());
}

#[test]
fn default_snapshot_name_has_correct_prefix() {
    let name = default_snapshot_name();
    assert!(
        name.starts_with("snap-"),
        "default snapshot name should start with snap-: {name}"
    );
}

#[test]
fn default_snapshot_name_is_valid() {
    let name = default_snapshot_name();
    assert!(
        validate_snapshot_name(&name).is_ok(),
        "default name should be valid: {name}"
    );
}

fn snapshot(name: &str, created_at: &str) -> WorkspaceSnapshotInfo {
    WorkspaceSnapshotInfo {
        name: name.to_string(),
        created_at: created_at.to_string(),
        path: format!("/snapshots/{name}"),
        labels: Default::default(),
        keep: false,
        ttl_secs: None,
        total_bytes: None,
        unique_bytes: None,
        shared_bytes: None,
    }
}

#[test]
fn garbage_collection_orders_snapshots_newest_first() {
    let mut snapshots = vec![
        snapshot("snap-20260101000000", "2026-01-01T00:00:00.000Z"),
        snapshot("snap-20260301000000", "2026-03-01T00:00:00.000Z"),
        snapshot("snap-20260201000000", "2026-02-01T00:00:00.000Z"),
    ];
    newest_first(&mut snapshots);
    assert_eq!(
        snapshots
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec![
            "snap-20260301000000",
            "snap-20260201000000",
            "snap-20260101000000"
        ]
    );
}

#[test]
fn garbage_collection_breaks_a_creation_time_tie_by_name() {
    // An imported archive keeps the creation time it was exported with, so two
    // snapshots can record the same instant. The order still has to be total, or
    // which one survives a keep-N run depends on the directory read order.
    let mut snapshots = vec![
        snapshot("imported-b", "2026-01-01T00:00:00.000Z"),
        snapshot("imported-a", "2026-01-01T00:00:00.000Z"),
        snapshot("imported-c", "2026-01-01T00:00:00.000Z"),
    ];
    newest_first(&mut snapshots);
    assert_eq!(
        snapshots
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["imported-c", "imported-b", "imported-a"]
    );
}

#[test]
fn copy_dir_recursive_handles_empty_src() {
    let dir = std::env::temp_dir().join(format!("enclave-snap-test-{}", std::process::id()));
    let src = dir.join("empty-src");
    let dst = dir.join("dst");
    fs::create_dir_all(&src).unwrap();

    let result = copy_dir_recursive(&src, &dst, None);
    assert!(result.is_ok(), "copy of empty dir should succeed");
    assert!(dst.exists(), "destination should exist");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn copy_dir_recursive_handles_nonexistent_src() {
    let dir = std::env::temp_dir().join(format!("enclave-snap-nosrc-{}", std::process::id()));
    let src = dir.join("does-not-exist");
    let dst = dir.join("dst");

    let result = copy_dir_recursive(&src, &dst, None);
    assert!(
        result.is_ok(),
        "copy of non-existent src should succeed by creating dst"
    );
    assert!(dst.exists(), "destination should be created");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn copy_dir_recursive_copies_nested_files() {
    let dir = std::env::temp_dir().join(format!("enclave-snap-nested-{}", std::process::id()));
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("file.txt"), "hello").unwrap();
    fs::write(src.join("sub/nested.txt"), "world").unwrap();

    let result = copy_dir_recursive(&src, &dst, None);
    assert!(result.is_ok());
    assert_eq!(fs::read_to_string(dst.join("file.txt")).unwrap(), "hello");
    assert_eq!(
        fs::read_to_string(dst.join("sub/nested.txt")).unwrap(),
        "world"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reset_path_creates_fresh_dir() {
    let dir = std::env::temp_dir().join(format!("enclave-snap-reset-{}", std::process::id()));
    let target = dir.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("old.txt"), "old").unwrap();

    reset_path(&target).unwrap();

    assert!(target.exists());
    assert!(
        fs::read_dir(&target).unwrap().count() == 0,
        "reset directory should be empty"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn copy_dir_recursive_stops_at_a_cancellation_checkpoint() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let dir = std::env::temp_dir().join(format!("enclave-snap-cancel-{}", uuid::Uuid::new_v4()));
    let src = dir.join("src");
    let dst = dir.join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("file.txt"), "hello").unwrap();

    let token = Arc::new(AtomicBool::new(true));
    let _scope = crate::operation::CancellationScope::enter(Some(token));
    let error = copy_dir_recursive(&src, &dst, None).expect_err("copy must stop");
    assert_eq!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::Cancelled,
        "{error:#}"
    );
    assert!(!dst.join("file.txt").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_options_validate_labels_and_ttl() {
    let mut options = SnapshotOptions::default();
    options.labels.insert("suite".to_string(), "ci".to_string());
    assert!(options.validate().is_ok());
    options
        .labels
        .insert("bad key".to_string(), "value".to_string());
    assert!(options.validate().is_err());
    options.labels.clear();
    options.ttl_secs = Some(0);
    assert!(options.validate().is_err());
    options.ttl_secs = Some(31_536_001);
    assert!(options.validate().is_err());
    options.ttl_secs = Some(60);
    assert!(options.validate().is_ok());
}

#[test]
fn copy_links_unchanged_files_from_the_previous_snapshot() {
    use std::os::unix::fs::MetadataExt;
    let dir = std::env::temp_dir().join(format!("enclave-snap-link-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let src = dir.join("src");
    let prev = dir.join("prev");
    let dst = dir.join("dst");
    fs::create_dir_all(&src).unwrap();
    // An unchanged file: same bytes written once, then cloned with its
    // timestamps so size/mtime match; ctime matches because neither is
    // touched again... except the clone is new, so copy first, then link
    // a second destination against the first to prove sharing.
    fs::write(src.join("same.txt"), "shared content").unwrap();
    fs::write(src.join("changed.txt"), "version one").unwrap();
    copy_dir_recursive(&src, &prev, None).unwrap();

    // Modify one file; the other is untouched (same size/mtime/ctime).
    std::thread::sleep(std::time::Duration::from_millis(10));
    fs::write(src.join("changed.txt"), "version two!!").unwrap();

    copy_dir_recursive(&src, &dst, Some(&prev)).unwrap();
    assert_eq!(
        fs::metadata(dst.join("same.txt")).unwrap().ino(),
        fs::metadata(prev.join("same.txt")).unwrap().ino(),
        "unchanged file must share its inode"
    );
    assert_ne!(
        fs::metadata(dst.join("changed.txt")).unwrap().ino(),
        fs::metadata(prev.join("changed.txt")).unwrap().ino(),
        "changed file must be a fresh copy"
    );
    assert_eq!(
        fs::read_to_string(dst.join("changed.txt")).unwrap(),
        "version two!!"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn make_tree_read_only_strips_file_write_keeps_dir_write() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("enclave-snap-ro-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/file.txt"), "data").unwrap();
    crate::workspace::snapshot::paths::make_tree_read_only(&dir).unwrap();
    let file_mode = fs::metadata(dir.join("sub/file.txt"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(file_mode & 0o222, 0, "files lose write");
    let dir_mode = fs::metadata(dir.join("sub")).unwrap().permissions().mode();
    assert_ne!(dir_mode & 0o200, 0, "dirs keep write for deletion");
    // Deletion still works through the writable directories.
    fs::remove_dir_all(&dir).unwrap();
}
