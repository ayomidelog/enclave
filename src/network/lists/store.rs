use super::*;

pub fn lists_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("network").join("lists")
}

pub fn list_dir(state_dir: &Path, name: &str) -> PathBuf {
    lists_dir(state_dir).join(name)
}

fn manifest_path(state_dir: &Path, name: &str) -> PathBuf {
    list_dir(state_dir, name).join("manifest.json")
}

pub(crate) fn snap_path(state_dir: &Path, name: &str, version: &str) -> PathBuf {
    list_dir(state_dir, name)
        .join("snap")
        .join(format!("{version}.snap"))
}

pub(crate) fn source_path(state_dir: &Path, name: &str, version: &str) -> PathBuf {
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

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}
