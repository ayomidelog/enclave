use super::*;

#[test]
fn ca_show_provisions_pem_with_fingerprint() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-ca-show-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (cert_path, _) = enclave_ca::ensure_ca(&dir).expect("ca");
    let shown = ca_show(&dir, &BTreeMap::new()).expect("ca shows");
    let pem = shown["certificate_pem"].as_str().expect("pem");
    assert_eq!(
        pem,
        std::fs::read_to_string(&cert_path)
            .expect("read ca")
            .as_str()
    );
    let sha256 = shown["sha256"].as_str().expect("fingerprint");
    assert_eq!(sha256.len(), 64);
    // The fingerprint recomputes over the DER bytes.
    let mut cursor = std::io::BufReader::new(pem.as_bytes());
    let der: Vec<_> = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<_, _>>()
        .expect("parse");
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let mut recomputed = String::with_capacity(64);
    for byte in Sha256::digest(der[0].as_ref()) {
        write!(recomputed, "{byte:02x}").expect("hex push");
    }
    assert_eq!(sha256, recomputed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_show_without_a_ca_fails_closed() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-ca-miss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let error = ca_show(&dir, &BTreeMap::new()).expect_err("missing ca must fail");
    assert_eq!(
        error.code,
        enclave_protocol::ErrorCode::NetworkCaUnavailable
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_status_reports_validity_issuer_and_attachments() {
    use std::collections::BTreeMap;
    let dir = std::env::temp_dir().join(format!("enclave-ca-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let unprovisioned = ca_status(&dir, &BTreeMap::new()).expect("status without ca");
    assert_eq!(unprovisioned["provisioned"], json!(false));
    assert_eq!(unprovisioned["attached"], json!([]));
    enclave_ca::ensure_ca(&dir).expect("ca");
    let status = ca_status(&dir, &BTreeMap::new()).expect("status");
    assert_eq!(status["provisioned"], json!(true));
    assert_eq!(status["subject"], json!("Enclave Local CA"));
    assert!(status["days_left"].as_i64().unwrap_or(0) > 300);
    assert!(status["not_after"].as_i64().unwrap_or(0) > status["not_before"].as_i64().unwrap_or(0));
    assert_eq!(status["issuer_present"], json!(false));
    assert_eq!(
        status["trust"]["not_covered"],
        json!(["java-keystore", "python-certifi"])
    );
    let _ = std::fs::remove_dir_all(&dir);
}
