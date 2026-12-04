//! Bearer tokens for remote control access.
//!
//! A token authenticates one uid over the TLS listener without a client
//! certificate. Only hashes rest on disk, under `<state>/auth/remote-tokens/`;
//! the value itself is shown once at creation and never again. A token may be
//! bound to one project, in which case requests bearing it must target that
//! project.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

const TOKEN_PREFIX: &str = "enk_";
const SECRET_BYTES: usize = 32;

fn tokens_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("auth").join("remote-tokens")
}

/// A minted token's metadata. The hash never leaves this module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteTokenMeta {
    pub id: String,
    pub name: String,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub hash: String,
}

/// The validated identity a bearer token carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteIdentity {
    pub uid: u32,
    pub project: Option<String>,
    pub token_id: String,
}

/// Mint a token, returning its id and one-time value.
pub fn mint_token(
    state_dir: &Path,
    uid: u32,
    name: &str,
    project: Option<&str>,
    ttl_secs: Option<u64>,
) -> Result<(String, String)> {
    if name.is_empty() || name.len() > 64 {
        bail!("token name must be 1-64 characters");
    }
    let dir = tokens_dir(state_dir);
    std::fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
    restrict(&dir)?;
    let id = uuid::Uuid::new_v4().to_string();
    let secret = random_secret()?;
    let now = unix_now()?;
    let meta = RemoteTokenMeta {
        id: id.clone(),
        name: name.to_string(),
        uid,
        project: project.map(str::to_string),
        created_at: now,
        expires_at: ttl_secs.map(|ttl| now.saturating_add(ttl)),
        hash: hash_secret(&secret),
    };
    let path = dir.join(format!("{id}.json"));
    let encoded = serde_json::to_vec_pretty(&meta)?;
    std::fs::write(&path, &encoded)
        .with_context(|| format!("failed to write {}", path.display()))?;
    restrict(&path)?;
    Ok((id, secret))
}

/// Metadata for a uid's tokens, newest first. Hashes are withheld.
pub fn list_tokens(state_dir: &Path, uid: u32) -> Result<Vec<RemoteTokenMeta>> {
    let mut tokens = Vec::new();
    for meta in read_all(state_dir)? {
        if meta.uid == uid {
            tokens.push(meta);
        }
    }
    tokens.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(tokens)
}

/// Revoke one of a uid's tokens by id.
pub fn revoke_token(state_dir: &Path, uid: u32, id: &str) -> Result<bool> {
    if id.contains('/') || id.contains('\0') {
        bail!("invalid token id");
    }
    let path = tokens_dir(state_dir).join(format!("{id}.json"));
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", path.display()))
        }
    };
    let meta: RemoteTokenMeta = serde_json::from_slice(&bytes)?;
    if meta.uid != uid {
        return Ok(false);
    }
    std::fs::remove_file(&path)?;
    Ok(true)
}

/// Validate a bearer value, returning who it authenticates.
///
/// Expired tokens are treated as absent. Comparison is constant-time over
/// the hash so the value cannot be probed byte by byte.
pub fn validate_token(state_dir: &Path, bearer: &str) -> Result<Option<RemoteIdentity>> {
    if !bearer.starts_with(TOKEN_PREFIX) {
        return Ok(None);
    }
    let candidate = hash_secret(bearer);
    let now = unix_now()?;
    for meta in read_all(state_dir)? {
        if !constant_time_equal(&meta.hash, &candidate) {
            continue;
        }
        if meta.expires_at.is_some_and(|expires| now >= expires) {
            return Ok(None);
        }
        return Ok(Some(RemoteIdentity {
            uid: meta.uid,
            project: meta.project.clone(),
            token_id: meta.id.clone(),
        }));
    }
    Ok(None)
}

fn read_all(state_dir: &Path) -> Result<Vec<RemoteTokenMeta>> {
    let dir = tokens_dir(state_dir);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", dir.display()))
        }
    };
    let mut tokens = Vec::new();
    for entry in entries.flatten() {
        if entry.path().extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let bytes = std::fs::read(entry.path())?;
        if let Ok(meta) = serde_json::from_slice::<RemoteTokenMeta>(&bytes) {
            tokens.push(meta);
        }
    }
    Ok(tokens)
}

fn random_secret() -> Result<String> {
    use base64::Engine;
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0_u8; SECRET_BYTES];
    rng.fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("system randomness unavailable"))?;
    Ok(format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    ))
}

fn hash_secret(secret: &str) -> String {
    use sha2::Digest;
    hex_encode(&sha2::Sha256::digest(secret.as_bytes()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn constant_time_equal(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right.iter())
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .context("system clock is before the epoch")
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Owner-only: token hashes are authentication material even hashed.
    let mode = if path.is_dir() { 0o700 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to restrict {}", path.display()))
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/src/auth/remote.rs"]
mod tests;
