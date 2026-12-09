//! The token files on disk.
//!
//! The module is split by the question each part answers. `paths` is where a
//! scope's tokens live, `permissions` is the checks that make reading one safe,
//! and this file is the operations over them: store, load, list, and remove.
//!
//! A file is named by a token name, which is a provider name or the slot an
//! environment token reads from. The store itself does not care which: it holds
//! what it was given a name for, and the resolution that decides whether a name
//! can ever reach a workspace lives in `manager`.

mod encryption;
mod paths;
mod permissions;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};

use super::names::validate_token_name;
use super::scope::TokenScope;

pub(in crate::auth) use paths::{ensure_auth_dir, token_dir_if_exists, token_path_for_name};
pub(in crate::auth) use permissions::validate_token_permissions;

/// A token file that exists, with when it was stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredToken {
    /// The name the token is stored under: a provider name, or the slot an
    /// environment token reads from.
    pub name: String,
    /// The file's modification time, which is when the token was last written.
    pub stored_at: SystemTime,
}

/// What a store did.
///
/// Overwriting is refused rather than done silently, so the two outcomes are
/// distinct rather than both being success: the caller has to know that the
/// token it just read from stdin was not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreOutcome {
    Stored(PathBuf),
    /// A token is already stored and `force` was not given.
    Exists(PathBuf),
}

impl StoreOutcome {
    pub fn path(&self) -> &Path {
        match self {
            Self::Stored(path) | Self::Exists(path) => path,
        }
    }

    pub fn stored(&self) -> bool {
        matches!(self, Self::Stored(_))
    }
}

/// Write a token, refusing to replace one that is already there.
pub(super) fn store_token(
    state_dir: &Path,
    scope: &TokenScope,
    provider: &str,
    token: &str,
    force: bool,
) -> Result<StoreOutcome> {
    validate_token_name(provider)?;
    let token_dir = paths::ensure_token_dir(state_dir, scope)?;
    let token_path = token_path_for_name(&token_dir, provider)?;
    if token_path.exists() && !force {
        return Ok(StoreOutcome::Exists(token_path));
    }
    // Sealed at rest (envelope encryption; see `encryption`): the file
    // alone cannot recover the value without the keyring. Atomic, so a
    // reader never sees a half-written token, and durable, because a
    // token that survived the command's exit status is the whole point
    // of storing it.
    let sealed = encryption::encrypt_token(state_dir, scope, provider, token)?;
    crate::fsutil::write_file_atomic(&token_path, &sealed, 0o600)
        .with_context(|| format!("failed to write token file {}", token_path.display()))?;
    Ok(StoreOutcome::Stored(token_path))
}

pub(super) fn load_token(
    state_dir: &Path,
    scope: &TokenScope,
    provider: &str,
) -> Result<Option<String>> {
    validate_token_name(provider)?;
    let Some(token_dir) = token_dir_if_exists(state_dir, scope)? else {
        return Ok(None);
    };
    let token_path = token_path_for_name(&token_dir, provider)?;
    if !token_path.exists() {
        return Ok(None);
    }
    validate_token_permissions(&token_path)?;
    let raw = fs::read(&token_path)
        .with_context(|| format!("failed to read token file {}", token_path.display()))?;
    let value = encryption::decrypt_token(state_dir, scope, provider, &raw)?;
    if !encryption::is_sealed(&raw) {
        // Legacy plaintext file: upgrade it in place so the plaintext
        // stops existing at rest. Best-effort — the value above is
        // already correct, and a failed rewrite retries next load.
        match encryption::encrypt_token(state_dir, scope, provider, &value) {
            Ok(sealed) => {
                if let Err(error) = crate::fsutil::write_file_atomic(&token_path, &sealed, 0o600) {
                    tracing::warn!(
                        "failed to encrypt legacy token file {} in place: {error:#}",
                        token_path.display()
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    "failed to prepare encryption for legacy token {}: {error:#}",
                    token_path.display()
                );
            }
        }
    }
    Ok(Some(value))
}

pub(super) fn token_exists(state_dir: &Path, scope: &TokenScope, provider: &str) -> Result<bool> {
    validate_token_name(provider)?;
    let Some(token_dir) = token_dir_if_exists(state_dir, scope)? else {
        return Ok(false);
    };
    let token_path = token_path_for_name(&token_dir, provider)?;
    Ok(token_path.exists())
}

pub(super) fn delete_token(state_dir: &Path, scope: &TokenScope, provider: &str) -> Result<bool> {
    validate_token_name(provider)?;
    let Some(token_dir) = token_dir_if_exists(state_dir, scope)? else {
        return Ok(false);
    };
    let token_path = token_path_for_name(&token_dir, provider)?;
    if !token_path.exists() {
        return Ok(false);
    }
    // Removed, not truncated: the file is what the workspace reads, so an
    // unlinked token is gone, while an empty file would still be injected.
    fs::remove_file(&token_path)
        .with_context(|| format!("failed to remove token file {}", token_path.display()))?;
    Ok(true)
}

/// The tokens stored in one namespace, with when each was stored.
pub(super) fn list_tokens(state_dir: &Path, scope: &TokenScope) -> Result<Vec<StoredToken>> {
    let Some(token_dir) = token_dir_if_exists(state_dir, scope)? else {
        return Ok(Vec::new());
    };
    let mut tokens = Vec::new();
    for entry in fs::read_dir(&token_dir)
        .with_context(|| format!("failed to read auth directory {}", token_dir.display()))?
    {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|file| file.to_str()) else {
            continue;
        };
        let Some(token_name) = name.strip_suffix(".token") else {
            continue;
        };
        // A file whose name or mode is wrong is not usable, so it is not reported
        // as configured. Reporting it would say a workspace will get a token that
        // the loader will then refuse to read.
        if validate_token_name(token_name).is_err() || validate_token_permissions(&path).is_err() {
            continue;
        }
        let metadata = fs::metadata(&path)
            .with_context(|| format!("failed to stat token file {}", path.display()))?;
        let stored_at = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        tokens.push(StoredToken {
            name: token_name.to_string(),
            stored_at,
        });
    }
    tokens.sort_by(|left, right| left.name.cmp(&right.name));
    tokens.dedup_by(|left, right| left.name == right.name);
    Ok(tokens)
}

/// One token's outcome in a rewrap pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrapEntry {
    pub scope: TokenScope,
    pub name: String,
    pub outcome: RewrapOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewrapOutcome {
    /// Re-sealed under the current key version (or upgraded from plaintext).
    Rewrapped,
    /// Already sealed under the current key version; untouched.
    AlreadyCurrent,
    /// Could not be decrypted or rewritten; left as-is for a later pass.
    Failed(String),
}

/// Re-seal every stored token under the keyring's current key version.
///
/// resumable: entries already current are skipped, failures are reported
/// per token and left untouched, so rerunning after fixing a key finishes
/// exactly the remainder.
pub(super) fn rewrap_all_tokens(state_dir: &Path) -> Result<Vec<RewrapEntry>> {
    let mut scopes = vec![TokenScope::Shared];
    if let Some(users_dir) = paths::token_dir_if_exists(state_dir, &TokenScope::Shared)
        .ok()
        .flatten()
        .map(|dir| dir.join("users"))
    {
        if let Ok(entries) = fs::read_dir(&users_dir) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    if let Some(user_id) = entry.file_name().to_str() {
                        if crate::auth::validate_user_id(user_id).is_ok() {
                            scopes.push(TokenScope::User(user_id.to_string()));
                        }
                    }
                }
            }
        }
    }
    let mut outcomes = Vec::new();
    for scope in scopes {
        let Some(token_dir) = paths::token_dir_if_exists(state_dir, &scope)? else {
            continue;
        };
        let mut names = Vec::new();
        for entry in fs::read_dir(&token_dir)
            .with_context(|| format!("failed to read auth directory {}", token_dir.display()))?
        {
            let entry = entry?;
            let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some(name) = file_name.strip_suffix(".token").map(str::to_string) else {
                continue;
            };
            if validate_token_name(&name).is_ok() {
                names.push(name);
            }
        }
        names.sort();
        for name in names {
            let token_path = token_path_for_name(&token_dir, &name)?;
            let outcome = rewrap_one(state_dir, &scope, &name, &token_path);
            outcomes.push(RewrapEntry {
                scope: scope.clone(),
                name,
                outcome,
            });
        }
    }
    Ok(outcomes)
}

fn rewrap_one(
    state_dir: &Path,
    scope: &TokenScope,
    name: &str,
    token_path: &Path,
) -> RewrapOutcome {
    let raw = match fs::read(token_path) {
        Ok(raw) => raw,
        Err(error) => return RewrapOutcome::Failed(format!("read failed: {error}")),
    };
    if encryption::is_sealed(&raw) && !encryption::needs_rewrap(state_dir, &raw) {
        return RewrapOutcome::AlreadyCurrent;
    }
    let value = match encryption::decrypt_token(state_dir, scope, name, &raw) {
        Ok(value) => value,
        Err(error) => return RewrapOutcome::Failed(format!("{error:#}")),
    };
    match encryption::encrypt_token(state_dir, scope, name, &value) {
        Ok(sealed) => match crate::fsutil::write_file_atomic(token_path, &sealed, 0o600) {
            Ok(()) => RewrapOutcome::Rewrapped,
            Err(error) => RewrapOutcome::Failed(format!("write failed: {error:#}")),
        },
        Err(error) => RewrapOutcome::Failed(format!("{error:#}")),
    }
}

#[cfg(test)]
#[path = "../../../tests/src/auth/storage.rs"]
mod tests;
