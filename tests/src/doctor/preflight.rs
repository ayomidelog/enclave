use super::*;

#[test]
fn human_bytes_scales_through_units() {
    assert_eq!(human_bytes(512), "512 B");
    assert_eq!(human_bytes(2048), "2.0 KiB");
    assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
}

#[test]
fn state_dir_reports_writability_and_free_space() {
    let dir =
        std::env::temp_dir().join(format!("enclave-preflight-state-{}", uuid::Uuid::new_v4()));
    let check = state_dir_check(&dir);
    assert_eq!(check.check, "state_dir");
    assert!(
        check.status == "pass" || check.status == "warn",
        "{}",
        check.message
    );
    assert!(check.message.contains("free"), "{}", check.message);
    let _ = std::fs::remove_dir_all(dir);
}
