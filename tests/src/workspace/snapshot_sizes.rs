use std::path::PathBuf;

use super::*;

fn snapshot_tree(root: &std::path::Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let dir = root.join(name);
    for (relative, content) in files {
        let path = dir.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(&path, content).expect("file");
    }
    dir
}

#[test]
fn shared_files_count_once_per_snapshot() {
    let root =
        std::env::temp_dir().join(format!("enclave-snapshot-sizes-{}", uuid::Uuid::new_v4()));
    let a = snapshot_tree(
        &root,
        "a",
        &[("fs/base", b"0123456789"), ("fs/changed", b"aaaa")],
    );
    let b = snapshot_tree(
        &root,
        "b",
        &[("fs/base", b"xxxxxxxxxx"), ("fs/changed", b"bbbbbbbb")],
    );
    let measured = sizes(&[("a".to_string(), a), ("b".to_string(), b)]).expect("sizes");
    assert_eq!(measured["a"].total_bytes, 14);
    assert_eq!(measured["a"].shared_bytes, 10);
    assert_eq!(measured["a"].unique_bytes, 4);
    assert_eq!(measured["b"].total_bytes, 18);
    assert_eq!(measured["b"].shared_bytes, 10);
    assert_eq!(measured["b"].unique_bytes, 8);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn missing_trees_measure_zero() {
    let root =
        std::env::temp_dir().join(format!("enclave-snapshot-empty-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).expect("root");
    let measured = sizes(&[("e".to_string(), root.join("e"))]).expect("sizes");
    assert_eq!(measured["e"].total_bytes, 0);
    let _ = std::fs::remove_dir_all(root);
}
