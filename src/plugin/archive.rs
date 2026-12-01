//! Safe extraction of plugin artifacts from tar archives.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use tar::Archive;

use super::plugins_root;

const MAX_ENTRIES: usize = 8192;
const MAX_BYTES: u64 = 256 * 1024 * 1024;

pub(super) fn prepare_source(
    state_dir: &Path,
    source: &Path,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let Some(gzip) = archive_kind(source) else {
        return Ok(None);
    };
    let metadata = fs::symlink_metadata(source)
        .with_context(|| format!("failed to inspect plugin archive {}", source.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("plugin archive {} must be a regular file", source.display());
    }
    let staging = plugins_root(state_dir).join(".staging");
    fs::create_dir_all(&staging)
        .with_context(|| format!("failed to create {}", staging.display()))?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure {}", staging.display()))?;
    let extracted = staging.join(format!("{}.extract", uuid::Uuid::new_v4()));
    fs::create_dir(&extracted)
        .with_context(|| format!("failed to create {}", extracted.display()))?;
    fs::set_permissions(&extracted, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure {}", extracted.display()))?;

    let result = (|| {
        let file = File::open(source)
            .with_context(|| format!("failed to open plugin archive {}", source.display()))?;
        if gzip {
            unpack(GzDecoder::new(file), &extracted)
        } else {
            unpack(file, &extracted)
        }
        .with_context(|| format!("failed to extract plugin archive {}", source.display()))?;
        find_plugin_root(&extracted)
    })();
    match result {
        Ok(root) => Ok(Some((root, extracted))),
        Err(error) => {
            let _ = fs::remove_dir_all(&extracted);
            Err(error)
        }
    }
}

fn archive_kind(source: &Path) -> Option<bool> {
    let name = source.file_name()?.to_str()?;
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Some(true)
    } else if name.ends_with(".tar") {
        Some(false)
    } else {
        None
    }
}

fn unpack<R: Read>(reader: R, destination: &Path) -> Result<()> {
    let mut archive = Archive::new(reader);
    let mut paths = HashSet::new();
    let mut entries = 0usize;
    let mut bytes = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        entries = entries.saturating_add(1);
        if entries > MAX_ENTRIES {
            bail!("plugin archive contains more than {MAX_ENTRIES} entries");
        }
        let path = entry
            .path()
            .context("plugin archive entry has an invalid path")?
            .into_owned();
        validate_entry_path(&path)?;
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            bail!(
                "plugin archive entry '{}' is not a regular file or directory",
                path.display()
            );
        }
        if kind.is_file() {
            bytes = bytes.saturating_add(entry.header().size()?);
            if bytes > MAX_BYTES {
                bail!("plugin archive exceeds {MAX_BYTES} bytes");
            }
        }
        if !paths.insert(path.clone()) {
            bail!(
                "plugin archive contains duplicate entry '{}'",
                path.display()
            );
        }
        ensure_no_symlink_ancestors(destination, &path)?;
        entry
            .unpack_in(destination)
            .with_context(|| format!("failed to unpack plugin entry '{}'", path.display()))?;
    }
    Ok(())
}

fn validate_entry_path(path: &Path) -> Result<()> {
    let mut components = path.components();
    let Some(Component::Normal(_)) = components.next() else {
        bail!("plugin archive contains unsafe entry '{}'", path.display());
    };
    if !components.all(|component| matches!(component, Component::Normal(_))) {
        bail!("plugin archive contains unsafe entry '{}'", path.display());
    }
    Ok(())
}

fn ensure_no_symlink_ancestors(root: &Path, path: &Path) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in path.components() {
        let Component::Normal(component) = component else {
            bail!("plugin archive contains unsafe entry '{}'", path.display());
        };
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!(
                    "plugin archive writes through symlinked entry '{}'",
                    current.display()
                )
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect {}", current.display()))
            }
        }
    }
    Ok(())
}

fn find_plugin_root(root: &Path) -> Result<PathBuf> {
    if root.join("plugin.toml").is_file() {
        return Ok(root.to_path_buf());
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir(root).with_context(|| format!("failed to read {}", root.display()))? {
        let entry = entry?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir())
            && entry.path().join("plugin.toml").is_file()
        {
            candidates.push(entry.path());
        }
    }
    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => bail!(
            "plugin archive must contain plugin.toml at its root or in one top-level directory"
        ),
        _ => bail!("plugin archive contains more than one directory with plugin.toml"),
    }
}
