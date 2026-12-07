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

mod names;
mod refs;
mod store;
mod versions;

#[cfg(test)]
pub use names::{
    builtin_text, BUILTIN_CHANNEL, BUILTIN_CLOUD_METADATA_NAMES, BUILTIN_CLOUD_METADATA_NETWORKS,
    BUILTIN_LOCAL_NAMES, BUILTIN_PACKAGE_REGISTRIES,
};
pub use names::{ensure_builtin, is_builtin, valid_name, BUILTIN_DOH_NAMES, BUILTIN_DOH_NETWORKS};
pub use refs::{list_references, rewrite_refs_to_exact, split_reference};
pub use store::{compile_version, list_dir, lists_dir, store_compiled};
pub(crate) use store::{read_manifest, write_manifest};
pub(super) use store::{snap_path, source_path};
pub use versions::{
    delete_list, delete_version, merge_entries, prune_versions, read_source, resolve, set_channel,
    set_feed, sniffed_json,
};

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

#[cfg(test)]
#[path = "../../../tests/src/network/lists_store.rs"]
mod tests;
