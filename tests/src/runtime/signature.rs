use super::*;

fn fixtures() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minisign")
}

fn layout(key: Option<&str>) -> (std::path::PathBuf, RuntimePaths) {
    let root = std::env::temp_dir().join(format!(
        "enclave-runtime-signature-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("temp root");
    std::fs::copy(fixtures().join("payload.bin"), root.join("enclave.tar.gz"))
        .expect("fixture archive");
    std::fs::copy(
        fixtures().join("payload.bin.minisig"),
        root.join("enclave.tar.gz.minisig"),
    )
    .expect("fixture signature");
    if let Some(key) = key {
        let trust = root.join("trust");
        std::fs::create_dir_all(&trust).expect("trust directory");
        std::fs::copy(fixtures().join(key), trust.join("release.pub")).expect("trust key");
    }
    let paths = RuntimePaths::resolve(Some(root.clone()));
    (root, paths)
}

#[test]
fn pinned_key_verifies_archive_and_rejects_tampering() {
    let (root, paths) = layout(Some("test.pub"));
    let archive = root.join("enclave.tar.gz");
    let signature = root.join("enclave.tar.gz.minisig");
    verify_if_configured(&paths, &archive, Some(&signature)).expect("valid signature");

    let missing = verify_if_configured(&paths, &archive, None).expect_err("signature required");
    assert_eq!(
        crate::error::code_of(&missing),
        crate::error::ErrorCode::RuntimeVerificationFailed
    );
    assert!(
        format!("{missing:#}").contains("signature is required"),
        "{missing:#}"
    );

    std::fs::write(&archive, b"tampered payload").expect("tamper archive");
    let tampered =
        verify_if_configured(&paths, &archive, Some(&signature)).expect_err("tampered archive");
    assert_eq!(
        crate::error::code_of(&tampered),
        crate::error::ErrorCode::RuntimeVerificationFailed
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn wrong_key_fails_verification() {
    let (root, paths) = layout(Some("other.pub"));
    let archive = root.join("enclave.tar.gz");
    let signature = root.join("enclave.tar.gz.minisig");
    assert!(
        verify_if_configured(&paths, &archive, Some(&signature)).is_err(),
        "a signature from another key must fail"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn no_pinned_key_skips_verification() {
    let (root, paths) = layout(None);
    let archive = root.join("enclave.tar.gz");
    verify_if_configured(&paths, &archive, None).expect("hash-only install");
    let _ = std::fs::remove_dir_all(root);
}
