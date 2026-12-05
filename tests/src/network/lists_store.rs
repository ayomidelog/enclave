use super::*;

fn state_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-lists-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

#[test]
fn names_reject_traversal_and_blanks() {
    assert!(valid_name("ads-and-trackers"));
    assert!(valid_name("team.block_v2"));
    assert!(!valid_name(""));
    assert!(!valid_name("../escape"));
    assert!(!valid_name("a/b"));
    assert!(!valid_name("UPPER"));
    assert!(!valid_name("has space"));
}

#[test]
fn compile_versions_monotonically_and_resolve() {
    let dir = state_dir("versions");
    let first = compile_version(&dir, "ads", ListFormat::Plain, "a.test\n", false).expect("v1");
    assert_eq!(first.version.as_str(), "1");
    assert_eq!(first.entries, 1);
    assert!(!first.digest.is_empty());
    let second =
        compile_version(&dir, "ads", ListFormat::Plain, "a.test\nb.test\n", false).expect("v2");
    assert_eq!(second.version.as_str(), "2");
    assert_eq!(second.entries, 2);
    assert_ne!(first.digest, second.digest);
    let resolved = resolve(&dir, "ads", "2").expect("resolves");
    assert_eq!(resolved.version, "2");
    assert_eq!(resolved.entry_count, 2);
    assert!(resolved.path.is_file());
    // Snapshot bytes load back through the netpolicy loader.
    let bytes = std::fs::read(&resolved.path).expect("read snap");
    let entries = enclave_netpolicy::lists::snapshot::load(&bytes).expect("loads");
    assert_eq!(entries.len(), 2);
    assert!(resolve(&dir, "ads", "9").is_err());
    assert!(resolve(&dir, "missing", "1").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_and_bad_names_fail_compile() {
    let dir = state_dir("strict");
    assert!(compile_version(&dir, "../x", ListFormat::Plain, "a.test\n", false).is_err());
    assert!(compile_version(&dir, "ok", ListFormat::Plain, "a.test\nbad name\n", true).is_err());
    // Non-strict keeps the good line.
    let record =
        compile_version(&dir, "ok", ListFormat::Plain, "a.test\nbad name\n", false).expect("loads");
    assert_eq!(record.entries, 1);
    assert_eq!(record.rejected, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn references_split_and_validate() {
    assert_eq!(
        split_reference("ads@3"),
        Some(("ads".to_string(), "3".to_string()))
    );
    assert_eq!(split_reference("noversion"), None);
    assert_eq!(split_reference("ads@"), None);
    assert_eq!(split_reference("@3"), None);
    assert_eq!(split_reference("../x@1"), None);
}
