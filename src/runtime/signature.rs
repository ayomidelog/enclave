//! Minisign verification for runtime archives.
//!
//! Release archives are signed in CI and the public half is pinned at
//! `packaging/release.pub`, which is embedded here. A GitHub install always
//! verifies its archive: against the operator's trust file when one is
//! installed (a private mirror pins its own key), otherwise against the
//! embedded release key. A release without a signature is refused. A local
//! file install is an explicit operator action, so it verifies only when a
//! `.minisig` sits beside the archive.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::paths::RuntimePaths;

/// The release public key, embedded so verification needs no setup.
const EMBEDDED_RELEASE_KEY: &str = include_str!("../../packaging/release.pub");

pub(crate) fn trust_key_path(paths: &RuntimePaths) -> std::path::PathBuf {
    paths.trust_key()
}

/// Verify a release download. The signature is required.
pub(crate) fn verify_release(
    paths: &RuntimePaths,
    archive: &Path,
    signature: Option<&Path>,
) -> Result<()> {
    let (key, origin) = verification_key(paths)?;
    let signature_path = signature.filter(|path| path.exists()).ok_or_else(|| {
        failed(
            archive,
            &origin,
            "this release has no signature; refusing an unsigned runtime download \
             (install a local file instead for releases that predate signing)"
                .to_string(),
        )
    })?;
    verify_bytes(&key, &origin, archive, signature_path)
}

/// Verify a local archive only when a signature sits beside it.
pub(crate) fn verify_local_if_signed(
    paths: &RuntimePaths,
    archive: &Path,
    signature: Option<&Path>,
) -> Result<()> {
    let Some(signature_path) = signature.filter(|path| path.exists()) else {
        return Ok(());
    };
    let (key, origin) = verification_key(paths)?;
    verify_bytes(&key, &origin, archive, signature_path)
}

/// The key to verify with: the operator's trust file first, else the embedded
/// release key. Returns the key and where it came from for error messages.
fn verification_key(paths: &RuntimePaths) -> Result<(minisign_verify::PublicKey, String)> {
    let key_path = trust_key_path(paths);
    if key_path.is_file() {
        let key = minisign_verify::PublicKey::from_file(&key_path).map_err(|error| {
            crate::error::coded_detailed(
                crate::error::ErrorCode::RuntimeVerificationFailed,
                format!("invalid trust key {}: {error}", key_path.display()),
                serde_json::json!({ "key": key_path.display().to_string() }),
            )
        })?;
        return Ok((key, format!("trust file {}", key_path.display())));
    }
    let encoded = EMBEDDED_RELEASE_KEY
        .lines()
        .nth(1)
        .unwrap_or_default()
        .trim();
    let key = minisign_verify::PublicKey::from_base64(encoded).map_err(|error| {
        crate::error::coded(
            crate::error::ErrorCode::RuntimeVerificationFailed,
            format!("embedded release key is not valid: {error}"),
        )
    })?;
    Ok((key, "embedded release key".to_string()))
}

fn verify_bytes(
    key: &minisign_verify::PublicKey,
    origin: &str,
    archive: &Path,
    signature_path: &Path,
) -> Result<()> {
    let signature = minisign_verify::Signature::from_file(signature_path)
        .map_err(|error| failed(archive, origin, format!("invalid signature {error}")))?;
    let bytes =
        fs::read(archive).with_context(|| format!("failed to read {}", archive.display()))?;
    key.verify(&bytes, &signature, false).map_err(|error| {
        failed(
            archive,
            origin,
            format!("runtime archive signature is not valid: {error}"),
        )
    })?;
    Ok(())
}

fn failed(archive: &Path, key: &str, message: String) -> anyhow::Error {
    crate::error::coded_detailed(
        crate::error::ErrorCode::RuntimeVerificationFailed,
        message,
        serde_json::json!({
            "archive": archive.display().to_string(),
            "key": key,
        }),
    )
}

#[cfg(test)]
#[path = "../../tests/src/runtime/signature.rs"]
mod tests;
