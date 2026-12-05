use super::*;

use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;

fn state_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-ca-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

fn verify_against(ca_pem: &str, leaf_pem: &str, name: &str) -> Result<(), rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_pem.as_bytes()).flatten() {
        roots.add(cert).expect("root parses");
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .expect("verifier builds");
    let leaf: Vec<_> = rustls_pemfile::certs(&mut leaf_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("leaf parses");
    let server_name = rustls::pki_types::ServerName::try_from(name.to_string()).expect("name");
    verifier
        .verify_server_cert(
            &leaf[0],
            &[],
            &server_name,
            &[],
            rustls::pki_types::UnixTime::now(),
        )
        .map(|_| ())
}

#[test]
fn ensure_creates_once_with_key_locked_down() {
    let dir = state_dir("ensure");
    let (cert_path, key_path) = ensure_ca(&dir).expect("creates");
    assert!(cert_path.is_file());
    assert!(key_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "CA key must be owner-only");
    }
    let first = std::fs::read(&cert_path).expect("read");
    // Second ensure neither rotates nor errors.
    let (cert_again, key_again) = ensure_ca(&dir).expect("idempotent");
    assert_eq!(cert_path, cert_again);
    assert_eq!(key_path, key_again);
    assert_eq!(std::fs::read(&cert_path).expect("read"), first);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn half_present_ca_fails_instead_of_orphaning() {
    let dir = state_dir("half");
    std::fs::create_dir_all(dir.join("network")).expect("dir");
    std::fs::write(ca_cert_path(&dir), "cert without key").expect("write");
    assert!(ensure_ca(&dir).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn issued_leaves_verify_for_their_name_only() {
    let dir = state_dir("issue");
    let paths = ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&paths.0).expect("read ca");
    let (leaf_pem, key_pem) = issue_leaf(&paths, "example.test").expect("issues");
    assert!(leaf_pem.contains("BEGIN CERTIFICATE"));
    assert!(key_pem.contains("PRIVATE KEY"));
    verify_against(&ca_pem, &leaf_pem, "example.test").expect("chains");
    // Wrong name fails: the leaf is good for exactly its SAN.
    assert!(verify_against(&ca_pem, &leaf_pem, "other.test").is_err());
    // A second CA does not verify this leaf either.
    let dir2 = state_dir("issue2");
    let paths2 = ensure_ca(&dir2).expect("ca2");
    let ca2_pem = std::fs::read_to_string(&paths2.0).expect("read ca2");
    assert_ne!(ca_pem, ca2_pem);
    assert!(verify_against(&ca2_pem, &leaf_pem, "example.test").is_err());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn leaves_cover_ip_literals_and_refuse_wildcards() {
    let dir = state_dir("sans");
    let paths = ensure_ca(&dir).expect("ca");
    let ca_pem = std::fs::read_to_string(&paths.0).expect("read ca");
    let (leaf_pem, _) = issue_leaf(&paths, "203.0.113.9").expect("ip leaf");
    verify_against(&ca_pem, &leaf_pem, "203.0.113.9").expect("ip SAN verifies");
    assert!(issue_leaf(&paths, "*.test").is_err());
    assert!(issue_leaf(&paths, "exa*mple.test").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
