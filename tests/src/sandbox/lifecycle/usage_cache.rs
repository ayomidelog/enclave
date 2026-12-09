use super::super::query::cached_dir_size;

fn usage_fixture(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "enclave-usage-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a"), vec![0u8; 100]).unwrap();
    dir
}

#[test]
fn usage_reports_the_walked_size() {
    let dir = usage_fixture("fresh");
    assert_eq!(cached_dir_size(&dir).unwrap(), 100);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn usage_is_cached_within_the_ttl() {
    let dir = usage_fixture("stale");
    assert_eq!(cached_dir_size(&dir).unwrap(), 100);
    // A file added right after the first read is invisible until the TTL
    // expires: the second call serves the cached value.
    std::fs::write(dir.join("b"), vec![0u8; 50]).unwrap();
    assert_eq!(cached_dir_size(&dir).unwrap(), 100);
    std::fs::remove_dir_all(&dir).unwrap();
}
