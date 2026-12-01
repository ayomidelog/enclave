use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

use super::*;

#[test]
fn pinned_key_verifies_archive_and_rejects_tampering() {
    let root = std::env::temp_dir().join(format!(
        "enclave-runtime-signature-{}",
        uuid::Uuid::new_v4()
    ));
    let trust = root.join("trust");
    fs::create_dir_all(&trust).expect("trust directory");
    let keypair = Ed25519KeyPair::from_seed_unchecked(&[41_u8; 32]).expect("keypair");
    fs::write(
        trust.join("release.pub"),
        base64::engine::general_purpose::STANDARD.encode(keypair.public_key().as_ref()),
    )
    .expect("trust key");
    let archive = root.join("enclave.tar.gz");
    fs::write(&archive, b"signed payload").expect("archive");
    let signature_path = root.join("enclave.tar.gz.sig");
    let digest = Sha256::digest(b"signed payload");
    let signature = keypair.sign(&digest);
    fs::write(
        &signature_path,
        base64::engine::general_purpose::STANDARD.encode(signature.as_ref()),
    )
    .expect("signature");

    let paths = RuntimePaths::resolve(Some(root.clone()));
    verify_if_configured(&paths, &archive, Some(&signature_path)).expect("valid signature");
    let missing = verify_if_configured(&paths, &archive, None).expect_err("signature required");
    assert!(
        format!("{missing:#}").contains("signature is required"),
        "{missing:#}"
    );

    fs::write(&archive, b"tampered payload").expect("tamper archive");
    assert!(
        verify_if_configured(&paths, &archive, Some(&signature_path)).is_err(),
        "tampered archive must fail"
    );
    let _ = fs::remove_dir_all(root);
}
