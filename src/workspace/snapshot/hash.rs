use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SnapshotDiffEntry {
    pub path: String,
    pub change: String,
    pub size_a: Option<u64>,
    pub size_b: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SnapshotVerification {
    pub name: String,
    pub ok: bool,
    pub expected: Option<String>,
    pub actual: String,
}

struct FileFingerprint {
    size: u64,
    hash: String,
}

pub fn digest_tree(roots: &[(&str, &Path)]) -> Result<String> {
    let mut digest = Sha256::new();
    let mut entries = Vec::new();
    for (prefix, root) in roots {
        collect(prefix, root, &mut entries)?;
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    for (path, fingerprint) in entries {
        digest.update(path.as_bytes());
        digest.update(b"\0");
        digest.update(fingerprint.hash.as_bytes());
    }
    Ok(format!("{:x}", digest.finalize()))
}

pub fn diff_trees(
    left: &[(&str, &Path)],
    right: &[(&str, &Path)],
) -> Result<Vec<SnapshotDiffEntry>> {
    let mut left_files = BTreeMap::new();
    let mut right_files = BTreeMap::new();
    for (prefix, root) in left {
        collect_files(prefix, root, &mut left_files)?;
    }
    for (prefix, root) in right {
        collect_files(prefix, root, &mut right_files)?;
    }
    let mut paths = left_files
        .keys()
        .chain(right_files.keys())
        .cloned()
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    let mut changes = Vec::new();
    for path in paths {
        match (left_files.get(&path), right_files.get(&path)) {
            (Some(a), Some(b)) if a.hash == b.hash && a.size == b.size => {}
            (Some(a), Some(b)) => changes.push(SnapshotDiffEntry {
                path,
                change: "modified".to_string(),
                size_a: Some(a.size),
                size_b: Some(b.size),
            }),
            (Some(a), None) => changes.push(SnapshotDiffEntry {
                path,
                change: "removed".to_string(),
                size_a: Some(a.size),
                size_b: None,
            }),
            (None, Some(b)) => changes.push(SnapshotDiffEntry {
                path,
                change: "added".to_string(),
                size_a: None,
                size_b: Some(b.size),
            }),
            (None, None) => {}
        }
    }
    Ok(changes)
}

fn collect(prefix: &str, root: &Path, entries: &mut Vec<(String, FileFingerprint)>) -> Result<()> {
    let mut files = BTreeMap::new();
    collect_files(prefix, root, &mut files)?;
    entries.extend(files);
    Ok(())
}

fn collect_files(
    prefix: &str,
    root: &Path,
    entries: &mut BTreeMap<String, FileFingerprint>,
) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((directory, relative)) = stack.pop() {
        for entry in fs::read_dir(&directory)
            .with_context(|| format!("failed to read {}", directory.display()))?
        {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let name = entry.file_name().to_string_lossy().to_string();
            let path = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            if file_type.is_symlink() {
                anyhow::bail!("snapshot contains a symlink at {}", entry.path().display());
            }
            if file_type.is_dir() {
                stack.push((entry.path(), path));
            } else if file_type.is_file() {
                let size = entry.metadata()?.len();
                let hash = hash_file(&entry.path())?;
                entries.insert(format!("{prefix}/{path}"), FileFingerprint { size, hash });
            }
        }
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

#[cfg(test)]
#[path = "../../../tests/src/workspace/snapshot_hash.rs"]
mod tests;
