//! Content-addressed caching of template setup results.
//!
//! A template build runs setup commands in a scratch workspace and snapshots
//! the result. When the inputs are unchanged — the resolved base digests, the
//! rendered commands and environment, the seed, and the sandbox rootfs they
//! run against — the snapshot would be identical, so the build reuses the
//! recorded trees instead of running setup again. The key scheme is versioned
//! so a change to the input set never matches entries recorded under the old
//! one.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::Digest;

const KEY_SCHEME: &str = "enclave-template-setup-v2";

pub struct SetupInputs<'a> {
    pub base_digests: &'a [String],
    pub setup: &'a [String],
    pub env: &'a [(String, String)],
    /// Resolved seed identity (`name@version:digest`), computed by the
    /// caller. The raw requirement string (`name@^1.0`) must never be keyed
    /// directly: publishing a new in-range version would reuse stale trees.
    pub seed: Option<&'a str>,
    pub sandbox_name: &'a str,
    pub sandbox_suite: &'a str,
    pub sandbox_mirror: &'a str,
}

pub fn key_for(inputs: &SetupInputs<'_>) -> String {
    let mut digest = sha2::Sha256::new();
    for field in [KEY_SCHEME, env!("CARGO_PKG_VERSION")] {
        digest.update(field.as_bytes());
        digest.update([0]);
    }
    // Base order is semantic (layer chain), so it feeds the key in order:
    // sorting would collide different chains over the same digest set.
    for base in inputs.base_digests {
        digest.update(base.as_bytes());
        digest.update([0]);
    }
    for command in inputs.setup {
        digest.update([0xff]);
        digest.update(command.as_bytes());
    }
    let mut env = inputs.env.to_vec();
    env.sort();
    for (key, value) in &env {
        digest.update([0xfe]);
        digest.update(key.as_bytes());
        digest.update([0]);
        digest.update(value.as_bytes());
    }
    if let Some(seed) = inputs.seed {
        digest.update(seed.as_bytes());
    }
    digest.update([0]);
    for field in [
        inputs.sandbox_name,
        inputs.sandbox_suite,
        inputs.sandbox_mirror,
    ] {
        digest.update(field.as_bytes());
        digest.update([0]);
    }
    format!("{:x}", digest.finalize())
}

#[cfg(test)]
#[path = "../../../tests/src/workspace/template_setup_cache.rs"]
mod tests;

fn cache_root(state_dir: &Path) -> PathBuf {
    state_dir.join("templates").join(".setup-cache")
}

fn cache_entry(state_dir: &Path, key: &str) -> PathBuf {
    cache_root(state_dir).join(key)
}

/// Copy a cached setup result into place, returning false on a miss.
pub fn fetch(state_dir: &Path, key: &str, destination: &Path) -> Result<bool> {
    let entry = cache_entry(state_dir, key);
    if !entry.join("fs").is_dir() || !entry.join("home-upper").is_dir() {
        return Ok(false);
    }
    crate::workspace::snapshot::copy_dir_recursive(&entry, destination, None)
        .with_context(|| format!("failed to copy setup cache entry {}", entry.display()))?;
    Ok(true)
}

/// Record a setup result for later rebuilds. A failure to record never fails
/// the build; the next rebuild simply runs setup again.
pub fn store(state_dir: &Path, key: &str, snapshot_path: &Path) {
    let entry = cache_entry(state_dir, key);
    if entry.is_dir() {
        return;
    }
    let staging = entry.with_file_name(format!(
        ".{key}-{}.staging",
        &uuid::Uuid::new_v4().to_string()[..8]
    ));
    let _ = std::fs::remove_dir_all(&staging);
    if crate::workspace::snapshot::copy_dir_recursive(snapshot_path, &staging, None).is_err() {
        let _ = std::fs::remove_dir_all(&staging);
        return;
    }
    if let Err(error) = crate::workspace::snapshot::seal_snapshot_payloads(&staging) {
        tracing::warn!("setup cache seal failed for {key}: {error:#}");
        let _ = std::fs::remove_dir_all(&staging);
        return;
    }
    if let Err(error) = std::fs::rename(&staging, &entry) {
        // A concurrent store may have created the entry first: remove our
        // staging tree instead of leaking it in the cache root.
        tracing::warn!("setup cache store for {key} failed to install: {error:#}");
        let _ = std::fs::remove_dir_all(&staging);
    }
}
