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
    /// Source format. `None` on older manifests (sniffed then).
    #[serde(default)]
    pub format: Option<ListFormat>,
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
    /// Feed backing, when the list refreshes from a URL instead of
    /// standing on manual compiles.
    #[serde(default)]
    pub feed: Option<FeedConfig>,
    #[serde(default)]
    pub feed_state: Option<FeedState>,
}

/// How one list refreshes from a feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedConfig {
    /// Feed URL: https, or plain http for loopback hosts only.
    pub url: String,
    pub format: ListFormat,
    #[serde(default)]
    pub strict: bool,
    /// Channel each accepted version moves (policies pin channels).
    pub channel: String,
    /// Seconds between refresh checks.
    pub refresh_secs: u64,
    /// Exact sha256 hex the body must match, when pinned.
    #[serde(default)]
    pub digest: Option<String>,
    /// Trusted minisign key (bare base64 or full .pub text);
    /// signatures fetch from `<url>.minisig` and are required when set.
    #[serde(default)]
    pub minisign_key: Option<String>,
    /// Shrink floor: fewer accepted entries keeps last-good.
    #[serde(default)]
    pub min_entries: Option<usize>,
    /// Growth guard: more than this multiple of last-good's entries
    /// keeps last-good. Defaults to 10x.
    #[serde(default = "default_growth_ratio")]
    pub max_growth_ratio: f64,
    /// Body size cap in bytes. Defaults to 128 MiB.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u64,
}

fn default_growth_ratio() -> f64 {
    10.0
}

fn default_max_bytes() -> u64 {
    128 * 1024 * 1024
}

/// Mutable feed refresh state, persisted with the manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeedState {
    #[serde(default)]
    pub last_checked: Option<String>,
    #[serde(default)]
    pub last_good_version: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Latest outcomes first, capped.
    #[serde(default)]
    pub history: Vec<FeedOutcome>,
}

/// One refresh attempt's outcome, for status and audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedOutcome {
    pub at: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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

/// Built-in DoH endpoint names: answers for these feed the T1 doh
/// sets, so DoH stays blocked even when a policy allows the name.
pub const BUILTIN_DOH_NAMES: &str = "doh-endpoints";
/// Built-in DoH network addresses: installed into the T1 doh sets at
/// every apply, so hardcoded-IP DoH dials drop without a lookup.
pub const BUILTIN_DOH_NETWORKS: &str = "doh-networks";
/// Built-in cloud metadata hostnames: always denied (the engine
/// hardcodes the addresses; this list makes the denial explicit).
pub const BUILTIN_CLOUD_METADATA_NAMES: &str = "cloud-metadata";
/// Built-in cloud metadata addresses: deny beside the names to cover
/// direct-IP dials that never resolve.
pub const BUILTIN_CLOUD_METADATA_NETWORKS: &str = "cloud-metadata-networks";
/// Built-in local-use names: denied so public names resolving into
/// private space cannot pass as local traffic.
pub const BUILTIN_LOCAL_NAMES: &str = "local-names";
/// Built-in package registry domains: the names behind the preset of
/// the same name, for allow-list references in custom policies.
pub const BUILTIN_PACKAGE_REGISTRIES: &str = "package-registries";
/// Channel the built-ins resolve through; seeding repairs it when an
/// operator tampers with it, so applies never fail on built-ins.
pub const BUILTIN_CHANNEL: &str = "stable";

/// Whether `name` is a built-in list. Built-ins seed from embedded
/// content and refuse operator mutation (CRUD guards on this).
pub fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        BUILTIN_DOH_NAMES
            | BUILTIN_DOH_NETWORKS
            | BUILTIN_CLOUD_METADATA_NAMES
            | BUILTIN_CLOUD_METADATA_NETWORKS
            | BUILTIN_LOCAL_NAMES
            | BUILTIN_PACKAGE_REGISTRIES
    )
}

fn builtin_source(name: &str) -> Option<(ListFormat, &'static str)> {
    match name {
        BUILTIN_DOH_NAMES => Some((ListFormat::Plain, include_str!("builtin/doh_endpoints.txt"))),
        BUILTIN_DOH_NETWORKS => Some((ListFormat::Cidr, include_str!("builtin/doh_networks.txt"))),
        BUILTIN_CLOUD_METADATA_NAMES => Some((
            ListFormat::Plain,
            include_str!("builtin/cloud_metadata.txt"),
        )),
        BUILTIN_CLOUD_METADATA_NETWORKS => Some((
            ListFormat::Cidr,
            include_str!("builtin/cloud_metadata_networks.txt"),
        )),
        BUILTIN_LOCAL_NAMES => Some((
            ListFormat::Wildcard,
            include_str!("builtin/local_names.txt"),
        )),
        BUILTIN_PACKAGE_REGISTRIES => Some((
            ListFormat::Plain,
            include_str!("builtin/package_registries.txt"),
        )),
        _ => None,
    }
}

/// Embedded built-in content for tests (drift pins, parse checks).
#[cfg(test)]
pub fn builtin_text(name: &str) -> Option<&'static str> {
    builtin_source(name).map(|(_, text)| text)
}

/// Ensure the built-in list `name` exists in the store and resolve it
/// through its channel. Seeds version 1 from embedded content on first
/// use; later calls only repair a tampered channel, never recompile,
/// so the seeded bytes stay byte-stable under the running binary.
pub fn ensure_builtin(state_dir: &Path, name: &str) -> Result<ResolvedSnapshot> {
    let (format, text) =
        builtin_source(name).ok_or_else(|| anyhow::anyhow!("'{name}' is not a built-in list"))?;
    if read_manifest(state_dir, name)?.is_none() {
        compile_version(state_dir, name, format, text, true)?;
        set_channel(state_dir, name, BUILTIN_CHANNEL, "1")?;
    }
    match resolve(state_dir, name, BUILTIN_CHANNEL) {
        Ok(resolved) => Ok(resolved),
        Err(_) => {
            let manifest = read_manifest(state_dir, name)?
                .ok_or_else(|| anyhow::anyhow!("built-in list '{name}' vanished mid-seed"))?;
            let latest = manifest
                .versions
                .keys()
                .filter_map(|version| version.parse::<u64>().ok())
                .max()
                .ok_or_else(|| anyhow::anyhow!("built-in list '{name}' has no versions"))?;
            tracing::warn!(
                "built-in list '{name}' channel repaired to version {latest}; operator edits to built-ins are not honored"
            );
            set_channel(state_dir, name, BUILTIN_CHANNEL, &latest.to_string())?;
            resolve(state_dir, name, BUILTIN_CHANNEL)
        }
    }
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

pub(crate) fn read_manifest(state_dir: &Path, name: &str) -> Result<Option<ListManifest>> {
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

pub(crate) fn write_manifest(state_dir: &Path, manifest: &ListManifest) -> Result<()> {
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
    store_compiled(state_dir, name, format, &parsed, text)
}

/// Store already-parsed entries as a new immutable version (feeds
/// parse once for guards, then store without re-parsing).
pub fn store_compiled(
    state_dir: &Path,
    name: &str,
    format: ListFormat,
    parsed: &enclave_netpolicy::lists::ParsedList,
    text: &str,
) -> Result<VersionRecord> {
    if !valid_name(name) {
        anyhow::bail!("invalid list name '{name}'");
    }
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
        format: Some(format),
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

/// Attach (or replace) a list's feed backing.
pub fn set_feed(state_dir: &Path, name: &str, feed: FeedConfig) -> Result<()> {
    let mut manifest =
        read_manifest(state_dir, name)?.ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    manifest.feed = Some(feed);
    write_manifest(state_dir, &manifest)
}

/// Point `channel` at an existing version.
pub fn set_channel(state_dir: &Path, name: &str, channel: &str, version: &str) -> Result<()> {
    if channel.is_empty() || channel.len() > 64 {
        anyhow::bail!("invalid channel name");
    }
    let mut manifest =
        read_manifest(state_dir, name)?.ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    if !manifest.versions.contains_key(version) {
        anyhow::bail!("list '{name}' has no version '{version}'");
    }
    manifest
        .channels
        .insert(channel.to_string(), version.to_string());
    write_manifest(state_dir, &manifest)
}

/// Drop versions except channel targets, exact pins live policies
/// hold, and the newest `keep`, removing their snapshot and source
/// files. netd already holds what it installed in memory, so pruning
/// never breaks live enforcement — but a pruned pin would fail its
/// next resolve (repush, re-apply), so pins stay on disk like channel
/// targets.
pub fn prune_versions(state_dir: &Path, name: &str, keep: usize) -> Result<usize> {
    let manifest =
        read_manifest(state_dir, name)?.ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    let mut pinned: std::collections::HashSet<String> =
        manifest.channels.values().cloned().collect();
    let mut versions: Vec<&String> = manifest.versions.keys().collect();
    versions.sort_by_key(|version| version.parse::<u64>().unwrap_or(u64::MAX));
    for version in versions.iter().rev().take(keep) {
        pinned.insert((*version).clone());
    }
    for version in manifest.versions.keys() {
        if !list_references(state_dir, name, Some(version)).is_empty() {
            pinned.insert(version.clone());
        }
    }
    let mut dropped = 0usize;
    for version in manifest.versions.keys() {
        if pinned.contains(version) {
            continue;
        }
        let _ = std::fs::remove_file(snap_path(state_dir, name, version));
        let _ = std::fs::remove_file(source_path(state_dir, name, version));
        dropped += 1;
    }
    if dropped > 0 {
        let mut manifest = manifest;
        manifest
            .versions
            .retain(|version, _| pinned.contains(version));
        write_manifest(state_dir, &manifest)?;
    }
    Ok(dropped)
}

/// Read one version's stored source text (feeds and incremental
/// edits merge from this; immutable versions never edit in place).
pub fn read_source(state_dir: &Path, name: &str, version: &str) -> Result<String> {
    let path = source_path(state_dir, name, version);
    std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read source for '{name}@{version}'"))
}

/// Merge incremental entry edits into source text: `remove` drops
/// exact-match lines (compared trimmed; comments and blanks survive
/// unless named), then `add` appends its lines. Pure line surgery —
/// the caller recompiles the result, so parse stats stay honest.
pub fn merge_entries(source: &str, add: &[String], remove: &[String]) -> String {
    let remove: std::collections::HashSet<&str> = remove.iter().map(|line| line.trim()).collect();
    let mut merged: Vec<&str> = source
        .lines()
        .filter(|line| !remove.contains(line.trim()))
        .collect();
    for line in add {
        merged.push(line.as_str());
    }
    let mut text = merged.join("\n");
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

/// Whether the source parses as JSON (for older manifests whose
/// versions recorded no format). The JSON grammar only accepts an
/// array or an object with `entries`, so the first non-space byte
/// decides.
pub fn sniffed_json(source: &str) -> bool {
    matches!(source.trim_start().chars().next(), Some('[') | Some('{'))
}

/// Delete one list with all its versions, channels, and feed state.
/// Built-ins refuse; lists a live policy references refuse with the
/// referencing workspaces named (deleting under a policy would fail
/// its next apply closed). Returns the dropped version count.
pub fn delete_list(state_dir: &Path, name: &str) -> Result<usize> {
    if is_builtin(name) {
        anyhow::bail!("'{name}' is a built-in list and cannot be deleted");
    }
    let manifest =
        read_manifest(state_dir, name)?.ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    let refs = list_references(state_dir, name, None);
    if !refs.is_empty() {
        anyhow::bail!("list '{name}' is referenced by {}", refs.join(", "));
    }
    let dropped = manifest.versions.len();
    std::fs::remove_dir_all(list_dir(state_dir, name))
        .with_context(|| format!("failed to delete list '{name}'"))?;
    Ok(dropped)
}

/// Delete one version's snapshot and source. Channel targets refuse
/// (move the channel first); exact pins a live policy holds refuse;
/// the last version refuses (delete the list instead).
pub fn delete_version(state_dir: &Path, name: &str, version: &str) -> Result<()> {
    if is_builtin(name) {
        anyhow::bail!("'{name}' is a built-in list and cannot be edited");
    }
    if version.parse::<u64>().is_err() {
        anyhow::bail!("invalid version '{version}'");
    }
    let manifest =
        read_manifest(state_dir, name)?.ok_or_else(|| anyhow::anyhow!("unknown list '{name}'"))?;
    if !manifest.versions.contains_key(version) {
        anyhow::bail!("list '{name}' has no version '{version}'");
    }
    if manifest.versions.len() == 1 {
        anyhow::bail!("list '{name}' has only version '{version}'; delete the list instead");
    }
    if let Some(channel) = manifest
        .channels
        .iter()
        .find(|(_, target)| target.as_str() == version)
        .map(|(channel, _)| channel.clone())
    {
        anyhow::bail!(
            "version '{version}' is the '{channel}' channel target; move the channel first"
        );
    }
    let refs = list_references(state_dir, name, Some(version));
    if !refs.is_empty() {
        anyhow::bail!("version '{version}' is pinned by {}", refs.join(", "));
    }
    let _ = std::fs::remove_file(snap_path(state_dir, name, version));
    let _ = std::fs::remove_file(source_path(state_dir, name, version));
    let mut manifest = manifest;
    manifest.versions.remove(version);
    write_manifest(state_dir, &manifest)?;
    Ok(())
}

/// Workspaces whose stored policy references `name` (`sandbox/workspace
/// (reference)` labels), optionally narrowed to one exact version.
/// Channel references count for every version: a channel move, not a
/// version delete, is how policies leave them.
pub fn list_references(state_dir: &Path, name: &str, version: Option<&str>) -> Vec<String> {
    let mut refs = Vec::new();
    let found = crate::registry::with_registry(state_dir, |registry| {
        let mut found = Vec::new();
        for (sandbox, entry) in registry.sandboxes.iter() {
            for (workspace, meta) in entry.workspaces.iter() {
                let Ok(Some(doc)) =
                    super::policy_doc::read_doc(std::path::Path::new(&meta.workspace_path))
                else {
                    continue;
                };
                for layer in doc.bundle.layers.values() {
                    for list in &layer.lists {
                        let Some((list_name, reference)) = split_reference(&list.reference) else {
                            continue;
                        };
                        if list_name != name {
                            continue;
                        }
                        let pinned = match version {
                            None => true,
                            Some(want) => reference == want,
                        };
                        if pinned {
                            found.push(format!("{sandbox}/{workspace} ({})", list.reference));
                        }
                    }
                }
            }
        }
        Ok(found)
    });
    if let Ok(found) = found {
        refs = found;
    }
    refs.sort();
    refs.dedup();
    refs
}

/// Rewrite every list reference in the bundle to its exact resolved
/// version (`name@channel` → `name@N`). netd only ever sees exact
/// versions; channels resolve here, daemon-side, at every apply, so a
/// channel move takes effect on the next push of the referencing
/// policy. Unresolvable references fail the apply closed.
pub fn rewrite_refs_to_exact(
    state_dir: &Path,
    bundle: &mut enclave_netpolicy::compiler::RawPolicyBundle,
) -> Result<()> {
    for layer in bundle.layers.values_mut() {
        for list in &mut layer.lists {
            let (name, reference) = split_reference(&list.reference)
                .ok_or_else(|| anyhow::anyhow!("malformed list reference '{}'", list.reference))?;
            let resolved = resolve(state_dir, &name, &reference)?;
            list.reference = format!("{}@{}", resolved.name, resolved.version);
        }
    }
    Ok(())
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
