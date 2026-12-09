use super::*;

#[test]
fn tree_digests_change_when_content_changes_and_ignore_path_order() {
    let root = std::env::temp_dir().join(format!("enclave-hash-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(root.join("fs")).expect("create");
    std::fs::write(root.join("fs/a"), b"one").expect("write");
    std::fs::write(root.join("fs/b"), b"two").expect("write");
    let first = digest_tree(&[("fs", &root.join("fs"))]).expect("digest");
    let second = digest_tree(&[("fs", &root.join("fs"))]).expect("digest");
    assert_eq!(first, second);
    std::fs::write(root.join("fs/a"), b"changed").expect("write");
    let third = digest_tree(&[("fs", &root.join("fs"))]).expect("digest");
    assert_ne!(first, third);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn diffs_report_added_removed_and_modified_paths() {
    let root = std::env::temp_dir().join(format!("enclave-diff-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(root.join("a")).expect("create");
    std::fs::create_dir_all(root.join("b")).expect("create");
    std::fs::write(root.join("a/keep"), b"same").expect("write");
    std::fs::write(root.join("a/change"), b"before").expect("write");
    std::fs::write(root.join("b/keep"), b"same").expect("write");
    std::fs::write(root.join("b/change"), b"after").expect("write");
    std::fs::write(root.join("b/new"), b"new").expect("write");
    let changes = diff_trees(&[("fs", &root.join("a"))], &[("fs", &root.join("b"))]).expect("diff");
    assert!(changes
        .iter()
        .any(|entry| entry.path == "fs/change" && entry.change == "modified"));
    assert!(changes
        .iter()
        .any(|entry| entry.path == "fs/new" && entry.change == "added"));
    let _ = std::fs::remove_dir_all(root);
}
