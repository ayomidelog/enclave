use super::*;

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
pub fn prune_versions(state_dir: &Path, name: &str, keep: usize) -> Result<Vec<String>> {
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
    let mut dropped: Vec<String> = Vec::new();
    for version in manifest.versions.keys() {
        if pinned.contains(version) {
            continue;
        }
        let _ = std::fs::remove_file(snap_path(state_dir, name, version));
        let _ = std::fs::remove_file(source_path(state_dir, name, version));
        dropped.push(version.clone());
    }
    if !dropped.is_empty() {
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
