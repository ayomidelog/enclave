//! Snapshot size accounting: apparent totals plus sharing estimates.
//!
//! Every snapshot of a workspace holds full trees, but copies made with
//! reflink share extents underneath, so apparent sizes overstate the cost of
//! keeping one more snapshot. A file counts as shared when another snapshot
//! of the same workspace holds the same relative path at the same size, which
//! on reflink filesystems is where the sharing actually is. It is an estimate
//! by metadata, not an extent walk: same size at the same path almost always
//! means an unchanged, shared file.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};

#[cfg(test)]
#[path = "../../../tests/src/workspace/snapshot_sizes.rs"]
mod tests;

#[derive(Debug, Clone, Default)]
pub(crate) struct SnapshotSizes {
    pub total_bytes: u64,
    pub unique_bytes: u64,
    pub shared_bytes: u64,
}

pub(crate) fn tree_bytes(dir: &Path) -> Result<u64> {
    Ok(inventory(dir)?.values().sum())
}

pub(crate) fn sizes(
    snapshots: &[(String, std::path::PathBuf)],
) -> Result<BTreeMap<String, SnapshotSizes>> {
    let mut trees: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    for (name, dir) in snapshots {
        trees.insert(name.clone(), inventory(dir)?);
    }
    let mut counts: BTreeMap<(String, u64), usize> = BTreeMap::new();
    for tree in trees.values() {
        for (path, size) in tree {
            *counts.entry((path.clone(), *size)).or_default() += 1;
        }
    }
    let mut out = BTreeMap::new();
    for (name, tree) in &trees {
        let mut sizes = SnapshotSizes::default();
        for (path, size) in tree {
            sizes.total_bytes += size;
            if counts
                .get(&(path.clone(), *size))
                .is_some_and(|count| *count > 1)
            {
                sizes.shared_bytes += size;
            } else {
                sizes.unique_bytes += size;
            }
        }
        out.insert(name.clone(), sizes);
    }
    Ok(out)
}

fn inventory(dir: &Path) -> Result<BTreeMap<String, u64>> {
    let mut files = BTreeMap::new();
    for tree in ["fs", "home-upper"] {
        let root = dir.join(tree);
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![root.clone()];
        while let Some(current) = stack.pop() {
            for entry in std::fs::read_dir(&current)
                .with_context(|| format!("failed to read {}", current.display()))?
            {
                let entry = entry?;
                let path = entry.path();
                let file_type = entry.file_type()?;
                if file_type.is_symlink() {
                    continue;
                } else if file_type.is_dir() {
                    stack.push(path);
                } else if file_type.is_file() {
                    let relative = path
                        .strip_prefix(&root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned();
                    files.insert(format!("{tree}/{relative}"), entry.metadata()?.len());
                }
            }
        }
    }
    Ok(files)
}
