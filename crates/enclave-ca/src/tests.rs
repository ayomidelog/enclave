use super::*;

use std::sync::Arc;

use rustls::client::danger::ServerCertVerifier;

fn state_dir(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-ca-{case}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    dir
}

fn issue_for(dir: &Path, hosts: &[&str], name: &str) -> (String, String, String) {
    ensure_ca(dir).expect("ca");
    let owned: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
    refresh_issuer(dir, &owned).expect("issuer");
    let ca_pem = std::fs::read_to_string(ca_cert_path(dir)).expect("read ca");
    let issuer = (issuer_cert_path(dir), issuer_key_path(dir));
    let (chain_pem, key_pem) = issue_leaf(&issuer, name).expect("issues");
    (ca_pem, chain_pem, key_pem)
}

fn verify_against(ca_pem: &str, chain_pem: &str, name: &str) -> Result<(), rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_pem.as_bytes()).flatten() {
        roots.add(cert).expect("root parses");
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .expect("verifier builds");
    let chain: Vec<_> = rustls_pemfile::certs(&mut chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("chain parses");
    let server_name = rustls::pki_types::ServerName::try_from(name.to_string()).expect("name");
    verifier
        .verify_server_cert(
            &chain[0],
            &chain[1..],
            &server_name,
            &[],
            rustls::pki_types::UnixTime::now(),
        )
        .map(|_| ())
}

fn validity_days(pem: &str) -> i64 {
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .expect("one cert")
        .expect("parses");
    let (_, cert) = x509_parser::parse_x509_certificate(&der).expect("x509 parses");
    let span = (cert.validity().not_after - cert.validity().not_before).expect("ordered");
    span.whole_days()
}

fn validity_hours(pem: &str) -> i64 {
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .expect("one cert")
        .expect("parses");
    let (_, cert) = x509_parser::parse_x509_certificate(&der).expect("x509 parses");
    let span = (cert.validity().not_after - cert.validity().not_before).expect("ordered");
    span.whole_hours()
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
fn lifetimes_cap_at_one_year_and_one_day() {
    let dir = state_dir("lifetimes");
    let (ca_pem, chain_pem, _) = issue_for(&dir, &["example.test"], "example.test");
    assert_eq!(validity_days(&ca_pem), 365);
    let issuer_pem = std::fs::read_to_string(issuer_cert_path(&dir)).expect("issuer");
    assert_eq!(validity_days(&issuer_pem), 365);
    assert_eq!(validity_hours(&chain_pem), 24);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn issued_leaves_verify_for_their_name_only() {
    let dir = state_dir("issue");
    let (ca_pem, chain_pem, key_pem) = issue_for(&dir, &["example.test"], "example.test");
    assert!(chain_pem.contains("BEGIN CERTIFICATE"));
    assert!(key_pem.contains("PRIVATE KEY"));
    verify_against(&ca_pem, &chain_pem, "example.test").expect("chains");
    // Wrong name fails: the leaf is good for exactly its SAN.
    assert!(verify_against(&ca_pem, &chain_pem, "other.test").is_err());
    // A second CA does not verify this leaf either.
    let dir2 = state_dir("issue2");
    let (ca2_pem, _, _) = issue_for(&dir2, &["example.test"], "example.test");
    assert_ne!(ca_pem, ca2_pem);
    assert!(verify_against(&ca2_pem, &chain_pem, "example.test").is_err());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn name_constraints_reject_hosts_outside_the_set() {
    let dir = state_dir("constrained");
    let (ca_pem, _, _) = issue_for(&dir, &["example.test"], "example.test");
    // Signing itself does not check: the constraint binds verifiers,
    // so issuance succeeds and verification refuses.
    let issuer = (issuer_cert_path(&dir), issuer_key_path(&dir));
    let (rogue_chain, _) = issue_leaf(&issuer, "rogue.test").expect("signs");
    assert!(verify_against(&ca_pem, &rogue_chain, "rogue.test").is_err());
    // Subdomains of a permitted base verify.
    let (sub_chain, _) = issue_leaf(&issuer, "api.example.test").expect("signs");
    verify_against(&ca_pem, &sub_chain, "api.example.test").expect("subdomain chains");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refresh_is_idempotent_and_empty_removes_the_issuer() {
    let dir = state_dir("refresh");
    ensure_ca(&dir).expect("ca");
    let hosts = vec!["example.test".to_string()];
    assert!(refresh_issuer(&dir, &hosts).expect("signs"));
    let first = std::fs::read(issuer_cert_path(&dir)).expect("read");
    assert!(!refresh_issuer(&dir, &hosts).expect("detects no change"));
    assert_eq!(std::fs::read(issuer_cert_path(&dir)).expect("read"), first);
    assert!(refresh_issuer(&dir, &[]).expect("removes"));
    assert!(!issuer_cert_path(&dir).is_file());
    assert!(!issuer_key_path(&dir).is_file());
    assert!(issue_leaf(
        &(issuer_cert_path(&dir), issuer_key_path(&dir)),
        "example.test"
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rotation_overlaps_trust_and_replaces_the_signer() {
    let dir = state_dir("rotate");
    let (ca_pem, chain_pem, _) = issue_for(&dir, &["example.test"], "example.test");
    rotate_ca(&dir, &["example.test".to_string()]).expect("rotates");
    let rotated = std::fs::read_to_string(ca_cert_path(&dir)).expect("read");
    assert_ne!(ca_pem, rotated);
    // The bundle carries both roots during the overlap, so the old
    // leaf still verifies while new leaves chain to the new root.
    let bundle = trust_bundle(&dir).expect("bundle");
    assert!(bundle.contains(ca_pem.trim()));
    assert!(bundle.contains(rotated.trim()));
    verify_against(&bundle, &chain_pem, "example.test").expect("old leaf survives");
    let issuer = (issuer_cert_path(&dir), issuer_key_path(&dir));
    let (fresh_chain, _) = issue_leaf(&issuer, "example.test").expect("issues");
    verify_against(&bundle, &fresh_chain, "example.test").expect("new leaf chains");
    verify_against(&rotated, &fresh_chain, "example.test").expect("new root alone suffices");
    // Past the overlap the bundle shrinks to the new root alone.
    std::fs::write(prev_until_path(&dir), "1").expect("expire");
    let pruned = trust_bundle(&dir).expect("bundle");
    assert!(!pruned.contains(ca_pem.trim()));
    assert!(!prev_cert_path(&dir).is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn leaves_cover_ip_literals_and_refuse_wildcards() {
    let dir = state_dir("sans");
    let (ca_pem, _, _) = issue_for(&dir, &["203.0.113.9"], "203.0.113.9");
    let issuer = (issuer_cert_path(&dir), issuer_key_path(&dir));
    let (chain_pem, _) = issue_leaf(&issuer, "203.0.113.9").expect("ip leaf");
    verify_against(&ca_pem, &chain_pem, "203.0.113.9").expect("ip SAN verifies");
    assert!(issue_leaf(&issuer, "*.test").is_err());
    assert!(issue_leaf(&issuer, "exa*mple.test").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
