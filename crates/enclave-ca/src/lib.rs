//! A local certificate authority for TLS interception.
//!
//! The daemon ensures one self-signed root per state dir
//! (`network/ca.crt` + `network/ca.key`); a constrained intermediate
//! (`network/ca.issuer.crt` + `network/ca.issuer.key`) signs the
//! short-lived leaf certificates `netd` issues per intercepted SNI.
//! The intermediate carries X.509 Name Constraints limited to the
//! current url-mode host set, so verifiers that honor constraints
//! reject any leaf for another name even if one leaked. Policy
//! remains the primary gate (interception only issues for SNIs the
//! policy covers); constraints are defense in depth.
//!
//! File layout and permissions are the trust story as much as the
//! crypto: keys are 0600 root, creation is create-new (a second
//! ensure never rotates a live CA under installed trust), and leaf
//! issuance never touches the store (in-memory in `netd`).
//!
//! Layout under `<state>/network/`:
//!
//! - `ca.crt` / `ca.key`: the root trust anchor (1 year).
//! - `ca.issuer.crt` / `ca.issuer.key`: the constrained issuing
//!   intermediate, re-signed whenever the url-mode host set changes.
//! - `ca.issuer.hosts`: the sorted host set the intermediate
//!   constrains to (one per line; the change detector).
//! - `ca.prev.crt` / `ca.prev.until`: the previous root during a
//!   rotation overlap, plus its expiry as unix seconds.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Root certificate validity: one year. Rotation is explicit
/// (`rotate_ca`), never silent, because installed trust anchors pin
/// this certificate.
const CA_DAYS: i64 = 365;
/// Intermediate validity matches the root: it is re-signed on every
/// host-set change and rotation, so expiry never strands issuance.
const ISSUER_DAYS: i64 = 365;
/// Leaf validity: twenty-four hours. Interception reissues per SNI
/// on a cold cache, so short leaves cost nothing and bound leaks.
const LEAF_HOURS: i64 = 24;
/// Rotation overlap: twice the leaf lifetime, so every leaf issued
/// under the old root has expired before its certificate leaves the
/// trust bundle.
pub const ROTATE_OVERLAP_SECS: u64 = 48 * 3600;

pub fn ca_cert_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.crt")
}

pub fn ca_key_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.key")
}

pub fn issuer_cert_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.issuer.crt")
}

pub fn issuer_key_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.issuer.key")
}

fn issuer_hosts_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.issuer.hosts")
}

fn prev_cert_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.prev.crt")
}

fn prev_until_path(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("ca.prev.until")
}

/// Ensure the state dir's root CA exists, creating it when both files
/// are missing. A half-present CA (cert without key or vice versa) is
/// an error, never silently repaired: regenerating one half orphans
/// the other half's trust or leaves.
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
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Enclave Local CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(CA_DAYS);
    params.serial_number = Some(random_serial()?);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    write_new_file(key_path, key.serialize_pem().as_bytes(), 0o600)?;
    write_new_file(cert_path, cert.pem().as_bytes(), 0o644)?;
    Ok((cert_path.to_path_buf(), key_path.to_path_buf()))
}

/// Re-sign the issuing intermediate when the url-mode host set
/// changed since the last call. Returns true when anything was
/// written. An empty set removes the intermediate, failing issuance
/// closed: with no url-mode hosts there is nothing to intercept.
/// `hosts` are concrete names (pattern bases, already normalized) or
/// IP literals; each becomes one permitted subtree.
pub fn refresh_issuer(state_dir: &Path, hosts: &[String]) -> Result<bool> {
    let mut sorted: Vec<String> = hosts.to_vec();
    sorted.sort();
    sorted.dedup();
    if stored_hosts(state_dir) == sorted {
        return Ok(false);
    }
    if sorted.is_empty() {
        remove_issuer(state_dir);
        return Ok(true);
    }
    sign_issuer(state_dir, &sorted)?;
    Ok(true)
}

fn stored_hosts(state_dir: &Path) -> Vec<String> {
    std::fs::read_to_string(issuer_hosts_path(state_dir))
        .map(|text| {
            text.lines()
                .filter(|line| !line.trim().is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn sign_issuer(state_dir: &Path, hosts: &[String]) -> Result<()> {
    let ca_pem = std::fs::read_to_string(ca_cert_path(state_dir)).context("root CA missing")?;
    let ca_key_pem =
        std::fs::read_to_string(ca_key_path(state_dir)).context("root CA key missing")?;
    let ca_key = rcgen::KeyPair::from_pem(&ca_key_pem).context("failed to parse root CA key")?;
    let root = rcgen::Issuer::from_ca_cert_pem(&ca_pem, &ca_key)
        .context("failed to parse root CA certificate")?;
    let mut params = rcgen::CertificateParams::new(vec!["Enclave URL-mode Issuer".to_string()])?;
    // Signs leaves only: no further intermediates below this one.
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.name_constraints = Some(rcgen::NameConstraints {
        permitted_subtrees: hosts
            .iter()
            .map(|host| permitted_subtree(host))
            .collect::<Result<Vec<_>>>()?,
        excluded_subtrees: Vec::new(),
    });
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(ISSUER_DAYS);
    params.serial_number = Some(random_serial()?);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.signed_by(&key, &root)?;
    // Key first, certificate second: a reader that lands between the
    // two sees a mismatched pair and fails closed instead of issuing
    // under a half-swapped intermediate.
    write_replace_file(
        &issuer_key_path(state_dir),
        key.serialize_pem().as_bytes(),
        0o600,
    )?;
    write_replace_file(&issuer_cert_path(state_dir), cert.pem().as_bytes(), 0o644)?;
    write_replace_file(
        &issuer_hosts_path(state_dir),
        format!("{}\n", hosts.join("\n")).as_bytes(),
        0o644,
    )?;
    Ok(())
}

fn permitted_subtree(host: &str) -> Result<rcgen::GeneralSubtree> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        return Ok(rcgen::GeneralSubtree::IpAddress(
            rcgen::CidrSubnet::from_addr_prefix(ip, prefix),
        ));
    }
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains('*') {
        anyhow::bail!("cannot constrain to host '{host}'");
    }
    Ok(rcgen::GeneralSubtree::DnsName(host.to_string()))
}

fn remove_issuer(state_dir: &Path) {
    let _ = std::fs::remove_file(issuer_cert_path(state_dir));
    let _ = std::fs::remove_file(issuer_key_path(state_dir));
    let _ = std::fs::remove_file(issuer_hosts_path(state_dir));
}

/// Rotate the root: the current certificate moves to the overlap
/// slot, a fresh root takes its place, and the intermediate is
/// re-signed under the new root for `hosts` (which should be the
/// current url-mode set). The old key is deleted, not kept: nothing
/// signs under the old root after rotation. Old leaves keep
/// verifying until the overlap lapses because [`trust_bundle`]
/// serves both certificates meanwhile.
pub fn rotate_ca(state_dir: &Path, hosts: &[String]) -> Result<()> {
    let cert_path = ca_cert_path(state_dir);
    let key_path = ca_key_path(state_dir);
    if !cert_path.is_file() || !key_path.is_file() {
        anyhow::bail!("nothing to rotate: ensure the CA first");
    }
    let current = std::fs::read(&cert_path).context("failed to read current CA")?;
    write_replace_file(&prev_cert_path(state_dir), &current, 0o644)?;
    let until = now_unix() + ROTATE_OVERLAP_SECS;
    write_replace_file(
        &prev_until_path(state_dir),
        until.to_string().as_bytes(),
        0o644,
    )?;
    let mut params = rcgen::CertificateParams::new(vec!["Enclave Local CA".to_string()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Enclave Local CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(CA_DAYS);
    params.serial_number = Some(random_serial()?);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    write_replace_file(key_path.as_path(), key.serialize_pem().as_bytes(), 0o600)?;
    write_replace_file(cert_path.as_path(), cert.pem().as_bytes(), 0o644)?;
    // Forced: the signer changed even when the host set did not.
    let _ = std::fs::remove_file(issuer_hosts_path(state_dir));
    refresh_issuer(state_dir, hosts)?;
    Ok(())
}

/// The certificates workspaces must trust: the current root plus the
/// previous root while its overlap lasts. An expired overlap slot is
/// pruned on sight, so the bundle shrinks back to one certificate on
/// its own.
pub fn trust_bundle(state_dir: &Path) -> Result<String> {
    let mut bundle = std::fs::read_to_string(ca_cert_path(state_dir)).context("root CA missing")?;
    let fresh = std::fs::read_to_string(prev_until_path(state_dir))
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .is_some_and(|until| now_unix() < until);
    if fresh {
        if let Ok(prev) = std::fs::read_to_string(prev_cert_path(state_dir)) {
            bundle.push_str(&prev);
            return Ok(bundle);
        }
    }
    let _ = std::fs::remove_file(prev_cert_path(state_dir));
    let _ = std::fs::remove_file(prev_until_path(state_dir));
    Ok(bundle)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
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

fn write_replace_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension("tmp");
    write_new_file(&tmp, bytes, mode)?;
    std::fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
    Ok(())
}

/// Issue a leaf certificate for `host` (a DNS name or IP literal),
/// signed by the issuing intermediate at `issuer_paths`. Returns
/// (chain PEM with the leaf first, leaf key PEM). The SAN carries
/// exactly the host; wildcards are refused (interception names
/// concrete SNIs).
pub fn issue_leaf(issuer_paths: &(PathBuf, PathBuf), host: &str) -> Result<(String, String)> {
    if host.contains('*') {
        anyhow::bail!("refusing wildcard SAN '{host}'");
    }
    let issuer_pem = std::fs::read_to_string(&issuer_paths.0)
        .with_context(|| format!("failed to read {}", issuer_paths.0.display()))?;
    let issuer_key_pem = std::fs::read_to_string(&issuer_paths.1)
        .with_context(|| format!("failed to read {}", issuer_paths.1.display()))?;
    let issuer_key =
        rcgen::KeyPair::from_pem(&issuer_key_pem).context("failed to parse issuer key")?;
    let issuer = rcgen::Issuer::from_ca_cert_pem(&issuer_pem, &issuer_key)
        .context("failed to parse issuer certificate")?;

    // `new` parses the SAN (IP literal vs DNS name) for us.
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()])?;
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::hours(LEAF_HOURS);
    params.serial_number = Some(random_serial()?);
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf = params
        .signed_by(&leaf_key, &issuer)
        .context("failed to sign leaf")?;
    Ok((
        format!("{}{}", leaf.pem(), issuer_pem),
        leaf_key.serialize_pem(),
    ))
}

fn random_serial() -> Result<rcgen::SerialNumber> {
    let mut bytes = [0u8; 8];
    getrandom_bytes(&mut bytes)?;
    // Positive, nonzero: clear the top bit, set the bottom one.
    bytes[0] &= 0x7f;
    bytes[7] |= 0x01;
    Ok(rcgen::SerialNumber::from_slice(&bytes))
}

fn getrandom_bytes(bytes: &mut [u8]) -> Result<()> {
    // `/dev/urandom` directly: no getrandom crate needed for serials
    // (keys come from rcgen's own RNG). No fallback: predictable
    // serials aid collision attacks, so a missing RNG fails issuance
    // instead of weakening it.
    use std::io::Read;
    let mut urandom =
        std::fs::File::open("/dev/urandom").context("no entropy source for serial")?;
    urandom
        .read_exact(bytes)
        .context("short read from entropy source")?;
    Ok(())
}

#[cfg(test)]
mod tests;
