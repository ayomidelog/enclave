//! Detached Ed25519 signatures for runtime archives.

use std::fs;
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use ring::signature;
use sha2::{Digest, Sha256};

use super::paths::RuntimePaths;

const SPKI_ED25519_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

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
    let signature_path = signature.filter(|path| path.exists()).ok_or_else(|| {
        anyhow!(
            "runtime archive signature is required because {} exists",
            key_path.display()
        )
    })?;
    let key = read_key(&key_path)?;
    let signature = read_signature(signature_path)?;
    let digest = Sha256::digest(
        fs::read(archive).with_context(|| format!("failed to read {}", archive.display()))?,
    );
    signature::UnparsedPublicKey::new(&signature::ED25519, &key)
        .verify(&digest, &signature)
        .map_err(|_| anyhow!("runtime archive signature does not match the pinned key"))?;
    Ok(())
}

fn read_key(path: &Path) -> Result<[u8; 32]> {
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let text = String::from_utf8(raw)
        .with_context(|| format!("runtime key {} is not UTF-8", path.display()))?;
    let key = if text.contains("BEGIN PUBLIC KEY") {
        let body = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let der = decode(body.trim())
            .with_context(|| format!("invalid PEM runtime key {}", path.display()))?;
        if der.len() != SPKI_ED25519_PREFIX.len() + 32 || !der.starts_with(SPKI_ED25519_PREFIX) {
            bail!(
                "runtime key {} is not an Ed25519 SubjectPublicKeyInfo",
                path.display()
            );
        }
        der[SPKI_ED25519_PREFIX.len()..].to_vec()
    } else {
        decode(text.trim()).with_context(|| format!("invalid runtime key {}", path.display()))?
    };
    key.try_into().map_err(|key: Vec<u8>| {
        anyhow!(
            "runtime key {} must be 32 bytes, found {}",
            path.display(),
            key.len()
        )
    })
}

fn read_signature(path: &Path) -> Result<Vec<u8>> {
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let text = String::from_utf8(raw)
        .with_context(|| format!("runtime signature {} is not UTF-8", path.display()))?;
    decode(text.trim()).with_context(|| format!("invalid runtime signature {}", path.display()))
}

fn decode(value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .context("invalid base64")
}

#[cfg(test)]
#[path = "../../tests/src/runtime/signature.rs"]
mod tests;
