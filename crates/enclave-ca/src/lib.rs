//! A local certificate authority for TLS interception.
//!
//! The daemon ensures one self-signed CA per state dir
//! (`network/ca.crt` + `network/ca.key`); `netd` issues short-lived
//! leaf certificates per intercepted SNI from it. Leaves carry a DNS
//! (or IP) SAN for exactly the name being intercepted — never
//! wildcards — and 30-day validity, so a leaked leaf dies on its own.
//!
//! File layout and permissions are the trust story as much as the
//! crypto: the key is 0600 root, creation is create-new (a second
//! ensure never rotates a live CA under installed trust), and leaf
//! issuance never touches the store (in-memory in `netd`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// CA certificate validity: ten years. Rotation is explicit
/// (delete + re-ensure), never silent, because installed trust
/// anchors pin this certificate.
const CA_DAYS: i64 = 365 * 10;
/// Leaf validity: thirty days. Interception reissues per SNI on a
/// cold cache, so short leaves cost nothing and bound leaks.
const LEAF_DAYS: i64 = 30;

pub fn ca_cert_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.crt")
}

pub fn ca_key_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.key")
}

/// Ensure the state dir's CA exists, creating it when both files are
/// missing. A half-present CA (cert without key or vice versa) is an
/// error, never silently repaired: regenerating one half orphans the
/// other half's trust or leaves.
pub fn ensure_ca(state_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let cert_path = ca_cert_path(state_dir);
    let key_path = ca_key_path(state_dir);
    match (cert_path.exists(), key_path.exists()) {
        (true, true) => Ok((cert_path, key_path)),
        (true, false) => anyhow::bail!(
            "CA certificate exists without its key at {}",
            key_path.display()
        ),
        (false, true) => anyhow::bail!(
            "CA key exists without its certificate at {}",
            cert_path.display()
        ),
        (false, false) => create_ca(state_dir, &cert_path, &key_path),
    }
}

fn create_ca(state_dir: &Path, cert_path: &Path, key_path: &Path) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(state_dir.join("network"))
        .with_context(|| format!("failed to create {}", state_dir.join("network").display()))?;
    let mut params = rcgen::CertificateParams::new(vec!["Enclave Local CA".to_string()])?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(CA_DAYS);
    params.serial_number = Some(random_serial());
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    write_new_file(key_path, key.serialize_pem().as_bytes(), 0o600)?;
    write_new_file(cert_path, cert.pem().as_bytes(), 0o644)?;
    Ok((cert_path.to_path_buf(), key_path.to_path_buf()))
}

#[cfg(unix)]
fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    use std::io::Write;
    file.write_all(bytes)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_new_file(path: &Path, bytes: &[u8], _mode: u32) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

/// Issue a leaf certificate for `host` (a DNS name or IP literal),
/// signed by the CA at `ca_paths`. Returns (leaf PEM chain, leaf key
/// PEM). The SAN carries exactly the host; wildcards are refused
/// (interception names concrete SNIs).
pub fn issue_leaf(ca_paths: &(PathBuf, PathBuf), host: &str) -> Result<(String, String)> {
    if host.contains('*') {
        anyhow::bail!("refusing wildcard SAN '{host}'");
    }
    let ca_pem = std::fs::read_to_string(&ca_paths.0)
        .with_context(|| format!("failed to read {}", ca_paths.0.display()))?;
    let ca_key_pem = std::fs::read_to_string(&ca_paths.1)
        .with_context(|| format!("failed to read {}", ca_paths.1.display()))?;
    let ca_key = rcgen::KeyPair::from_pem(&ca_key_pem).context("failed to parse CA key")?;
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key)
        .context("failed to parse CA certificate")?;

    // `new` parses the SAN (IP literal vs DNS name) for us.
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()])?;
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(LEAF_DAYS);
    params.serial_number = Some(random_serial());
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf = params
        .signed_by(&leaf_key, &issuer)
        .context("failed to sign leaf")?;
    Ok((leaf.pem(), leaf_key.serialize_pem()))
}

fn random_serial() -> rcgen::SerialNumber {
    let mut bytes = [0u8; 8];
    getrandom_bytes(&mut bytes);
    // Positive, nonzero: clear the top bit, set the bottom one.
    bytes[0] &= 0x7f;
    bytes[7] |= 0x01;
    rcgen::SerialNumber::from_slice(&bytes)
}

fn getrandom_bytes(bytes: &mut [u8]) {
    // `/dev/urandom` directly: no getrandom crate needed for serials
    // (keys come from rcgen's own RNG).
    use std::io::Read;
    if let Ok(mut urandom) = std::fs::File::open("/dev/urandom") {
        let _ = urandom.read_exact(bytes);
    }
    if bytes.iter().all(|byte| *byte == 0) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0x5eed);
        bytes.copy_from_slice(&nanos.to_le_bytes()[..bytes.len().min(16)]);
    }
}

#[cfg(test)]
mod tests;
