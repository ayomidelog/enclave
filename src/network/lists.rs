//! Daemon-side list store: versioned snapshots on disk.
//!
//! Layout under `<state>/network/lists/<name>/`:
//!
//! ```text
//! manifest.json            versions, channels, digests, stats
//! snap/<version>.snap      snapshot bytes (see netpolicy lists::snapshot)
//! source/<version>.txt     source text (audit + recompile)
//! ```
//!
//! Versions are monotonic ints assigned at compile; channels name a
//! version and resolve at apply. Files are immutable once written
//! (versions never reassigned), manifests swap atomically, and every
//! read validates (fail closed on corruption, never a partial list).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use enclave_netpolicy::lists::parse::parse;
use enclave_netpolicy::lists::ListFormat;

/// One compiled version, as recorded in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionRecord {
    pub version: String,
    pub digest: String,
    pub entries: usize,
    pub categories: Vec<String>,
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub skipped: usize,
    pub unsupported_lines: usize,
    pub created_at: String,
}

/// A list's manifest: versions plus channel pointers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListManifest {
    pub name: String,
    #[serde(default)]
    pub counter: u64,
    #[serde(default)]
    pub versions: BTreeMap<String, VersionRecord>,
    #[serde(default)]
    pub channels: BTreeMap<String, String>,
}

/// A resolved reference: exact version plus its snapshot location.
#[derive(Debug, Clone)]
pub struct ResolvedSnapshot {
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    pub digest: String,
    pub entry_count: usize,
    pub categories: Vec<String>,
}

/// A validated list name: lowercase alphanumerics plus `.`, `_`, `-`
/// (no slashes, so names cannot escape the store directory).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

pub fn lists_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("lists")
}

pub fn list_dir(state_dir: &Path, name: &str) -> PathBuf {
    lists_dir(state_dir).join(name)
}

fn manifest_path(state_dir: &Path, name: &str) -> PathBuf {
    list_dir(state_dir, name).join("manifest.json")
}

fn snap_path(state_dir: &Path, name: &str, version: &str) -> PathBuf {
    list_dir(state_dir, name)
        .join("snap")
        .join(format!("{version}.snap"))
}

fn source_path(state_dir: &Path, name: &str, version: &str) -> PathBuf {
    list_dir(state_dir, name)
        .join("source")
        .join(format!("{version}.txt"))
}

fn read_manifest(state_dir: &Path, name: &str) -> Result<Option<ListManifest>> {
    let path = manifest_path(state_dir, name);
    match std::fs::read(&path) {
        Ok(raw) => {
            let manifest: ListManifest = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            Ok(Some(manifest))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn write_manifest(state_dir: &Path, manifest: &ListManifest) -> Result<()> {
    let path = manifest_path(state_dir, &manifest.name);
    crate::fsutil::write_file_atomic(&path, &serde_json::to_vec_pretty(manifest)?, 0o600)
        .with_context(|| format!("failed to write {}", path.display()))
}

/// Compile `text` as `format` into a new immutable version of `name`.
/// Returns the version record; strict parsing aborts on rejection.
pub fn compile_version(
    state_dir: &Path,
    name: &str,
    format: ListFormat,
    text: &str,
    strict: bool,
) -> Result<VersionRecord> {
    if !valid_name(name) {
        anyhow::bail!("invalid list name '{name}'");
    }
    let parsed = parse(format, text, strict)
        .map_err(|error| anyhow::anyhow!("list '{name}' failed to parse: {error}"))?;
    let snapshot = enclave_netpolicy::lists::snapshot::save(&parsed.entries)
        .map_err(|error| anyhow::anyhow!("list '{name}' failed to compile: {error}"))?;
    let digest = hex_digest(&snapshot);
    let dir = list_dir(state_dir, name);
    std::fs::create_dir_all(dir.join("snap"))
        .with_context(|| format!("failed to create list dir for '{name}'"))?;
    std::fs::create_dir_all(dir.join("source"))
        .with_context(|| format!("failed to create list dir for '{name}'"))?;
    let mut manifest = read_manifest(state_dir, name)?.unwrap_or(ListManifest {
        name: name.to_string(),
        ..ListManifest::default()
    });
    manifest.counter += 1;
    let version = manifest.counter.to_string();
    crate::fsutil::write_file_atomic(&snap_path(state_dir, name, &version), &snapshot, 0o600)
        .with_context(|| format!("failed to write snapshot for '{name}'"))?;
    crate::fsutil::write_file_atomic(
        &source_path(state_dir, name, &version),
        text.as_bytes(),
        0o600,
    )
    .with_context(|| format!("failed to write source for '{name}'"))?;
    let record = VersionRecord {
        version: version.clone(),
        digest,
        entries: parsed.entries.len(),
        categories: snapshot_categories(&parsed.entries),
        accepted: parsed.stats.accepted,
        duplicates: parsed.stats.duplicates,
        rejected: parsed.stats.rejected,
        skipped: parsed.stats.skipped,
        unsupported_lines: parsed.stats.unsupported_lines,
        created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    manifest.versions.insert(version, record.clone());
    write_manifest(state_dir, &manifest)?;
    Ok(record)
}

fn snapshot_categories(entries: &[enclave_netpolicy::lists::ParsedEntry]) -> Vec<String> {
    let mut categories: Vec<String> = entries
        .iter()
        .flat_map(|entry| entry.categories.iter().cloned())
        .collect();
    categories.sort();
    categories.dedup();
    categories
}

fn hex_digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Resolve `name@version-or-channel` to an exact version. Missing
/// lists, versions, and channels all fail (fail closed at apply).
pub fn resolve(state_dir: &Path, name: &str, reference: &str) -> Result<ResolvedSnapshot> {
    let manifest = read_manifest(state_dir, name)?
        .ok_or_else(|| anyhow::anyhow!("unknown list '{name}' (referenced as '{reference}')"))?;
    let version = manifest
        .channels
        .get(reference)
        .cloned()
        .filter(|version| manifest.versions.contains_key(version))
        .or_else(|| {
            manifest
                .versions
                .contains_key(reference)
                .then(|| reference.to_string())
        })
        .ok_or_else(|| anyhow::anyhow!("list '{name}' has no version '{reference}'"))?;
    let record = manifest
        .versions
        .get(&version)
        .expect("version resolved above");
    Ok(ResolvedSnapshot {
        name: name.to_string(),
        version,
        path: snap_path(state_dir, name, &record.version),
        digest: record.digest.clone(),
        entry_count: record.entries,
        categories: record.categories.clone(),
    })
}

/// Split `name@version-or-channel` into its halves.
pub fn split_reference(reference: &str) -> Option<(String, String)> {
    let (name, version) = reference.split_once('@')?;
    if name.is_empty() || version.is_empty() || !valid_name(name) {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

#[cfg(test)]
#[path = "../../tests/src/network/lists_store.rs"]
mod tests;
