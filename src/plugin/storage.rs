use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::PluginView;

const STORES: [&str; 2] = ["snapshots", "templates"];
const MAX_ENTRIES: usize = 1_000_000;

pub(crate) fn plugin_for(state_dir: &Path, store: &str) -> Result<Option<PluginView>> {
    if !STORES.contains(&store) {
        bail!("unsupported plugin store '{store}'");
    }
    let plugins = super::list(state_dir)?;
    Ok(plugins.into_iter().find(|plugin| {
        plugin.enabled && plugin.kind == "storage" && plugin.stores.iter().any(|item| item == store)
    }))
}

pub(crate) fn has_store(state_dir: &Path, store: &str) -> Result<bool> {
    Ok(plugin_for(state_dir, store)?.is_some())
}

pub(crate) fn put_snapshot(
    state_dir: &Path,
    workspace: &crate::workspace::WorkspaceMetadata,
    name: &str,
    directory: &Path,
) -> Result<()> {
    crate::workspace::validate_snapshot_name(name)?;
    put(
        state_dir,
        "snapshots",
        &format!("{}/{}/{}", workspace.sandbox_id, workspace.id, name),
        directory,
    )
}

pub(crate) fn put_template(
    state_dir: &Path,
    project: &str,
    name: &str,
    version: &str,
    directory: &Path,
) -> Result<()> {
    put(
        state_dir,
        "templates",
        &format!("{project}/{name}/{version}"),
        directory,
    )
}

pub(crate) fn ensure_snapshot_local(
    state_dir: &Path,
    workspace: &crate::workspace::WorkspaceMetadata,
    name: &str,
) -> Result<()> {
    crate::workspace::validate_snapshot_name(name)?;
    let root = Path::new(&workspace.workspace_path).join("snapshots");
    fs::create_dir_all(&root).with_context(|| format!("failed to create {}", root.display()))?;
    let destination =
        crate::fsutil::ensure_path_within(&root, &root.join(name), "snapshot directory")?;
    let fetched = ensure_local(
        state_dir,
        "snapshots",
        &format!("{}/{}/{}", workspace.sandbox_id, workspace.id, name),
        &destination,
    )?;
    if !destination.exists() {
        return Ok(());
    }
    if !destination.join("snapshot.json").is_file()
        || !destination.join("fs").is_dir()
        || !destination.join("home-upper").is_dir()
    {
        bail!("snapshot '{name}' is incomplete");
    }
    if fetched && !crate::workspace::verify_snapshot_directory(&destination)? {
        let _ = fs::remove_dir_all(&destination);
        bail!("snapshot '{name}' failed verification after restore from storage");
    }
    Ok(())
}

pub(crate) fn ensure_template_local(
    state_dir: &Path,
    project: &str,
    name: &str,
    version: &str,
) -> Result<()> {
    let root = crate::workspace::template_project_root(state_dir, project);
    fs::create_dir_all(&root).with_context(|| format!("failed to create {}", root.display()))?;
    let _ = fs::create_dir_all(root.join(name));
    let destination = crate::fsutil::ensure_path_within(
        &root,
        &root.join(name).join(version),
        "template directory",
    )?;
    ensure_local(
        state_dir,
        "templates",
        &format!("{project}/{name}/{version}"),
        &destination,
    )?;
    if !destination.exists() {
        return Ok(());
    }
    if !destination.join("manifest.json").is_file() {
        bail!("template {name}@{version} is incomplete");
    }
    Ok(())
}

pub(crate) fn delete_snapshot(
    state_dir: &Path,
    workspace: &crate::workspace::WorkspaceMetadata,
    name: &str,
) -> Result<()> {
    crate::workspace::validate_snapshot_name(name)?;
    delete(
        state_dir,
        "snapshots",
        &format!("{}/{}/{}", workspace.sandbox_id, workspace.id, name),
    )
}

pub(crate) fn delete_template(
    state_dir: &Path,
    project: &str,
    name: &str,
    version: &str,
) -> Result<()> {
    delete(
        state_dir,
        "templates",
        &format!("{project}/{name}/{version}"),
    )
}

fn put(state_dir: &Path, store: &str, key: &str, directory: &Path) -> Result<()> {
    let Some(plugin) = plugin_for(state_dir, store)? else {
        return Ok(());
    };
    if !directory.is_dir() {
        bail!("{} is not a directory", directory.display());
    }
    let staging = staging_path(state_dir, &plugin, "put")?;
    let result = (|| {
        fs::create_dir(&staging)
            .with_context(|| format!("failed to create {}", staging.display()))?;
        crate::workspace::copy_dir_recursive(directory, &staging)?;
        validate_staging(state_dir, &plugin, &staging)?;
        call(
            state_dir,
            &plugin,
            "storage.put",
            serde_json::json!({
                "store": store,
                "key": key,
                "path": staging.to_string_lossy(),
            }),
        )
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

fn ensure_local(state_dir: &Path, store: &str, key: &str, destination: &Path) -> Result<bool> {
    if destination.is_dir() {
        return Ok(false);
    }
    let Some(plugin) = plugin_for(state_dir, store)? else {
        return Ok(false);
    };
    let staging = staging_path(state_dir, &plugin, "get")?;
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no parent directory", destination.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let local = parent.join(format!(
        ".{}.{}.staging",
        destination
            .file_name()
            .unwrap_or_default()
            .to_string_lossy(),
        &uuid::Uuid::new_v4().to_string()[..8]
    ));
    let result = (|| {
        call(
            state_dir,
            &plugin,
            "storage.get",
            serde_json::json!({
                "store": store,
                "key": key,
                "path": staging.to_string_lossy(),
            }),
        )?;
        validate_staging(state_dir, &plugin, &staging)?;
        validate_tree(&staging)?;
        if fs::read_dir(&staging)?.next().is_none() {
            bail!("storage plugin {} returned no data for {key}", plugin.name);
        }
        crate::workspace::copy_dir_recursive(&staging, &local)?;
        match fs::rename(&local, destination) {
            Ok(()) => Ok(()),
            Err(_) if destination.is_dir() => Ok(()),
            Err(error) => {
                Err(error).with_context(|| format!("failed to install {}", destination.display()))
            }
        }
    })();
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&local);
    result.map(|()| true)
}

fn delete(state_dir: &Path, store: &str, key: &str) -> Result<()> {
    let Some(plugin) = plugin_for(state_dir, store)? else {
        return Ok(());
    };
    call(
        state_dir,
        &plugin,
        "storage.delete",
        serde_json::json!({ "store": store, "key": key }),
    )
}

fn call(
    state_dir: &Path,
    plugin: &PluginView,
    method: &str,
    params: serde_json::Value,
) -> Result<()> {
    let response = super::supervisor::global().call(
        state_dir,
        plugin,
        &serde_json::json!({ "method": method, "params": params }),
    )?;
    if let Some(error) = response.get("error") {
        bail!("storage plugin {} returned an error: {error}", plugin.name);
    }
    Ok(())
}

fn staging_path(state_dir: &Path, plugin: &PluginView, direction: &str) -> Result<PathBuf> {
    let data = super::process::ensure_data_dir(state_dir, &plugin.name)?;
    let data =
        fs::canonicalize(&data).with_context(|| format!("failed to resolve {}", data.display()))?;
    let root = data.join("storage").join(direction);
    fs::create_dir_all(&root).with_context(|| format!("failed to create {}", root.display()))?;
    let root =
        fs::canonicalize(&root).with_context(|| format!("failed to resolve {}", root.display()))?;
    if !root.starts_with(&data) {
        bail!("storage staging root escapes plugin data directory");
    }
    Ok(root.join(uuid::Uuid::new_v4().to_string()))
}

fn validate_staging(state_dir: &Path, plugin: &PluginView, staging: &Path) -> Result<()> {
    let data = super::process::ensure_data_dir(state_dir, &plugin.name)?;
    let data =
        fs::canonicalize(&data).with_context(|| format!("failed to resolve {}", data.display()))?;
    let staging = fs::canonicalize(staging)
        .with_context(|| format!("failed to resolve {}", staging.display()))?;
    if !staging.starts_with(&data) || !staging.is_dir() {
        bail!("storage staging path escapes plugin data directory");
    }
    Ok(())
}

fn validate_tree(root: &Path) -> Result<()> {
    let mut stack = vec![root.to_path_buf()];
    let mut entries = 0usize;
    while let Some(path) = stack.pop() {
        for entry in
            fs::read_dir(&path).with_context(|| format!("failed to read {}", path.display()))?
        {
            let entry = entry?;
            entries += 1;
            if entries > MAX_ENTRIES {
                bail!("storage plugin returned more than {MAX_ENTRIES} entries");
            }
            let metadata = fs::symlink_metadata(entry.path())
                .with_context(|| format!("failed to inspect {}", entry.path().display()))?;
            if metadata.file_type().is_symlink() {
                bail!("storage plugin returned symlink {}", entry.path().display());
            }
            if metadata.is_dir() {
                stack.push(entry.path());
            } else if !metadata.is_file() {
                bail!(
                    "storage plugin returned non-file {}",
                    entry.path().display()
                );
            }
        }
    }
    Ok(())
}
