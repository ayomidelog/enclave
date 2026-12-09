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

fn code_of(error: &anyhow::Error) -> crate::error::ErrorCode {
    crate::error::code_of(error)
}

#[test]
fn pinned_key_verifies_archive_and_rejects_tampering() {
    let (root, paths) = layout(Some("test.pub"));
    let archive = root.join("enclave.tar.gz");
    let signature = root.join("enclave.tar.gz.minisig");
    verify_release(&paths, &archive, Some(&signature)).expect("valid signature");

    let missing = verify_release(&paths, &archive, None).expect_err("signature required");
    assert_eq!(
        code_of(&missing),
        crate::error::ErrorCode::RuntimeVerificationFailed
    );
    assert!(
        format!("{missing:#}").contains("no signature"),
        "{missing:#}"
    );

    std::fs::write(&archive, b"tampered payload").expect("tamper archive");
    let tampered =
        verify_release(&paths, &archive, Some(&signature)).expect_err("tampered archive");
    assert_eq!(
        code_of(&tampered),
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
        verify_release(&paths, &archive, Some(&signature)).is_err(),
        "a signature from another key must fail"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn release_without_a_trust_file_uses_the_embedded_key() {
    // The fixture is signed by the test key, not the embedded release key, so
    // verification must fail closed rather than skip: reaching the validity
    // check proves the embedded key was used.
    let (root, paths) = layout(None);
    let archive = root.join("enclave.tar.gz");
    let signature = root.join("enclave.tar.gz.minisig");
    let error = verify_release(&paths, &archive, Some(&signature)).expect_err("wrong key");
    assert_eq!(
        code_of(&error),
        crate::error::ErrorCode::RuntimeVerificationFailed
    );
    assert!(format!("{error:#}").contains("not valid"), "{error:#}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn embedded_release_key_parses() {
    let encoded = EMBEDDED_RELEASE_KEY
        .lines()
        .nth(1)
        .unwrap_or_default()
        .trim();
    minisign_verify::PublicKey::from_base64(encoded).expect("embedded release key parses");
}

#[test]
fn local_install_without_a_signature_stays_hash_only() {
    let (root, paths) = layout(None);
    let archive = root.join("enclave.tar.gz");
    verify_local_if_signed(&paths, &archive, None).expect("hash-only local install");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn local_install_with_a_signature_verifies_it() {
    let (root, paths) = layout(Some("test.pub"));
    let archive = root.join("enclave.tar.gz");
    let signature = root.join("enclave.tar.gz.minisig");
    verify_local_if_signed(&paths, &archive, Some(&signature)).expect("valid local signature");
    let _ = std::fs::remove_dir_all(root);
}
