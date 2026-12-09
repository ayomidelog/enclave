use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{bail, Context, Result};

use super::manifest::{load_manifest, validate_name, PluginView};
use super::plugins_root;
use super::signature::TrustStore;

const MAX_FILES: usize = 8192;
const MAX_BYTES: u64 = 256 * 1024 * 1024;
static INSTALL_LOCK: Mutex<()> = Mutex::new(());

pub fn install_source(state_dir: &Path, source: &str) -> Result<PluginView> {
    match super::download::parse(source)? {
        Some(remote) => {
            let (archive, staging) = super::download::download(state_dir, &remote)?;
            let result = install(state_dir, &archive);
            let _ = fs::remove_dir_all(&staging);
            result
        }
        None => install(state_dir, Path::new(source)),
    }
}

pub fn install(state_dir: &Path, source: &Path) -> Result<PluginView> {
    let _install = INSTALL_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    crate::operation::check_cancelled()?;
    let root = plugins_root(state_dir);
    let staging_root = root.join(".staging");
    fs::create_dir_all(&staging_root)
        .with_context(|| format!("failed to create {}", staging_root.display()))?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("failed to secure {}", root.display()))?;
    fs::set_permissions(&staging_root, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure {}", staging_root.display()))?;

    let (source, extracted) = match super::archive::prepare_source(state_dir, source)? {
        Some((source, cleanup)) => (source, Some(cleanup)),
        None => (source_root(source)?, None),
    };
    let id = uuid::Uuid::new_v4().to_string();
    let staging = staging_root.join(&id);
    let backup = staging_root.join(format!("{id}.backup"));
    let mut plugin_name: Option<String> = None;
    let result = (|| {
        copy_tree(&source, &staging)?;
        let trust = TrustStore::load(state_dir)?;
        let view = load_manifest(&staging.join("plugin.toml"), trust.as_ref())
            .context("installed plugin is invalid")?;
        validate_name(&view.name)?;
        plugin_name = Some(view.name.clone());
        crate::operation::check_cancelled()?;

        let destination = root.join(&view.name);
        let _catalog = crate::plugin::CATALOG_LOCK
            .write()
            .unwrap_or_else(|error| error.into_inner());
        match fs::symlink_metadata(&destination) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!(
                    "plugin destination {} must not be a symlink",
                    destination.display()
                )
            }
            Ok(metadata) if !metadata.is_dir() => {
                bail!(
                    "plugin destination {} is not a directory",
                    destination.display()
                )
            }
            Ok(_) => {
                fs::rename(&destination, &backup)
                    .with_context(|| format!("failed to move {} aside", destination.display()))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect {}", destination.display()))
            }
        }

        if let Err(error) = fs::rename(&staging, &destination) {
            if backup.exists() {
                let _ = fs::rename(&backup, &destination);
            }
            return Err(error)
                .with_context(|| format!("failed to install {}", destination.display()));
        }
        let mut view = match load_manifest(&destination.join("plugin.toml"), trust.as_ref()) {
            Ok(view) => view,
            Err(error) => {
                let _ = fs::remove_dir_all(&destination);
                if backup.exists() {
                    let _ = fs::rename(&backup, &destination);
                }
                return Err(error).context("installed plugin failed verification");
            }
        };
        // Validate enabled-state BEFORE declaring success: after the swap,
        // an error here previously returned Err with the new plugin in
        // place and the backup deleted below, destroying rollback.
        match super::state::effective_enabled(state_dir, &view.name, view.enabled) {
            Ok(enabled) => view.enabled = enabled,
            Err(error) => {
                let _ = fs::remove_dir_all(&destination);
                if backup.exists() {
                    let _ = fs::rename(&backup, &destination);
                }
                return Err(error).context("installed plugin failed validation");
            }
        }
        super::auth::clear_cache();
        super::sink::invalidate();
        let _ = crate::plugin::logs::append(state_dir, &view.name, "installed");
        let _ = fs::remove_dir_all(&backup);
        Ok(view)
    })();
    let _ = fs::remove_dir_all(&staging);
    if let Some(extracted) = extracted {
        let _ = fs::remove_dir_all(extracted);
    }
    if result.is_err() && backup.exists() {
        // Only discard the backup once something valid occupies the
        // destination; if the restore renames above failed, keep the
        // backup for manual recovery instead of deleting the only copy.
        let Some(plugin_name) = &plugin_name else {
            return result;
        };
        let destination = root.join(plugin_name);
        let _ = &plugin_name;
        if destination.exists() {
            let _ = fs::remove_dir_all(&backup);
        } else if let Err(error) = fs::rename(&backup, &destination) {
            tracing::warn!(
                "failed to restore plugin backup {} after install error: {error:#}; backup kept for manual recovery",
                backup.display()
            );
        }
    }
    result
}

fn source_root(source: &Path) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(source)
        .with_context(|| format!("failed to inspect plugin source {}", source.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("plugin source {} must not be a symlink", source.display());
    }
    if metadata.is_dir() {
        return Ok(source.to_path_buf());
    }
    if metadata.is_file()
        && source.file_name().and_then(|name| name.to_str()) == Some("plugin.toml")
    {
        return source
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| anyhow::anyhow!("plugin source {} has no parent", source.display()));
    }
    bail!(
        "plugin source {} must be a directory or a plugin.toml manifest",
        source.display()
    )
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)
        .with_context(|| format!("failed to create {}", destination.display()))?;
    fs::set_permissions(destination, fs::Permissions::from_mode(0o755))?;
    let mut stack = vec![(source.to_path_buf(), destination.to_path_buf())];
    let mut files = 0usize;
    let mut bytes = 0u64;
    while let Some((current_source, current_destination)) = stack.pop() {
        crate::operation::check_cancelled()?;
        for entry in fs::read_dir(&current_source)
            .with_context(|| format!("failed to read {}", current_source.display()))?
        {
            let entry = entry?;
            let source_path = entry.path();
            let destination_path = current_destination.join(entry.file_name());
            let metadata = fs::symlink_metadata(&source_path)
                .with_context(|| format!("failed to inspect {}", source_path.display()))?;
            if metadata.file_type().is_symlink() {
                bail!(
                    "plugin source contains a symlink: {}",
                    source_path.display()
                );
            }
            if metadata.is_dir() {
                fs::create_dir(&destination_path)
                    .with_context(|| format!("failed to create {}", destination_path.display()))?;
                fs::set_permissions(&destination_path, fs::Permissions::from_mode(0o755))?;
                stack.push((source_path, destination_path));
                continue;
            }
            if !metadata.is_file() {
                bail!(
                    "plugin source contains a non-regular file: {}",
                    source_path.display()
                );
            }
            files += 1;
            if files > MAX_FILES {
                bail!("plugin source contains more than {MAX_FILES} files");
            }
            bytes = bytes.saturating_add(metadata.len());
            if bytes > MAX_BYTES {
                bail!("plugin source exceeds {MAX_BYTES} bytes");
            }
            fs::copy(&source_path, &destination_path).with_context(|| {
                format!(
                    "failed to copy {} to {}",
                    source_path.display(),
                    destination_path.display()
                )
            })?;
            let mode = metadata.permissions().mode() & 0o777;
            fs::set_permissions(&destination_path, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}
