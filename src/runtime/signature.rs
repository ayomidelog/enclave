//! Minisign verification for runtime archives.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::paths::RuntimePaths;

pub(crate) fn trust_key_path(paths: &RuntimePaths) -> std::path::PathBuf {
    paths.trust_key()
}

pub(crate) fn verify_if_configured(
    paths: &RuntimePaths,
    archive: &Path,
    signature: Option<&Path>,
) -> Result<()> {
    let key_path = trust_key_path(paths);
    if !key_path.exists() {
        return Ok(());
    }
    let failed = |message: String| {
        crate::error::coded_detailed(
            crate::error::ErrorCode::RuntimeVerificationFailed,
            message,
            serde_json::json!({
                "archive": archive.display().to_string(),
                "key": key_path.display().to_string(),
            }),
        )
    };
    let signature_path = signature.filter(|path| path.exists()).ok_or_else(|| {
        failed(format!(
            "runtime archive signature is required because {} exists",
            key_path.display()
        ))
    })?;
    let key = minisign_verify::PublicKey::from_file(&key_path)
        .map_err(|error| failed(format!("invalid trust key {}: {error}", key_path.display())))?;
    let signature = minisign_verify::Signature::from_file(signature_path)
        .map_err(|error| failed(format!("invalid signature {error}")))?;
    let bytes =
        fs::read(archive).with_context(|| format!("failed to read {}", archive.display()))?;
    key.verify(&bytes, &signature, false)
        .map_err(|error| failed(format!("runtime archive signature is not valid: {error}")))?;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/runtime/signature.rs"]
mod tests;
