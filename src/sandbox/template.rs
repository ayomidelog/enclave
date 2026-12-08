//! Sandbox templates: named, reusable prepared rootfs layers.
//!
//! A sandbox template is a rootfs cache entry captured from a paused sandbox
//! after setup ran in it. Pausing freezes the sandbox's processes while its
//! mounts stay live, so the captured tree is the consistent merged view. New
//! sandboxes use one exactly like a suite cache entry, by passing its name as
//! the suite: the bootstrap looks the name up in the same index. Templates
//! and suites share that namespace, so neither side may take a name the
//! other holds.

use std::path::Path;

use anyhow::{bail, Context, Result};

use super::cache;
use super::types::SandboxStatus;

pub use super::cache::CacheEntryInfo as SandboxTemplateInfo;

pub fn build_template(
    state_dir: &Path,
    sandbox_selector: &str,
    name: &str,
) -> Result<SandboxTemplateInfo> {
    crate::operation::check_cancelled()?;
    validate_name(name)?;
    let metadata = crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = super::resolve_sandbox_id(registry, sandbox_selector)?;
        registry
            .sandboxes
            .get(&sandbox_id)
            .map(|entry| entry.metadata.clone())
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_selector}' not found"))
    })?;
    match metadata.status {
        SandboxStatus::Paused => {}
        _ => bail!(
            "sandbox '{}' must be paused to capture a template; pausing freezes its processes so the captured rootfs is consistent",
            metadata.name
        ),
    }
    let cache_dir = super::rootfs_cache_dir(state_dir);
    if cache_dir.join(name).exists() {
        bail!("rootfs cache entry '{name}' already exists");
    }
    let rootfs = super::effective_rootfs_path(&metadata);
    // Unique staging per call plus deferred cleanup: a fixed staging path
    // raced concurrent builds of the same name, and failures left staging
    // (or an unregistered installed dir) blocking every retry.
    let staging = cache_dir.join(format!(
        ".{name}-staging-{}",
        &uuid::Uuid::new_v4().to_string()[..8]
    ));
    let entry_dir = cache_dir.join(name);
    let mut installed = false;
    let build_result = (|| -> Result<()> {
        let _ = std::fs::remove_dir_all(&staging);
        super::bootstrap::copy_cached_rootfs(Path::new(&rootfs), &staging)?;
        crate::operation::check_cancelled()?;
        std::fs::rename(&staging, &entry_dir)
            .with_context(|| format!("failed to install template '{name}'"))?;
        installed = true;
        cache::register_as(&cache_dir, name, &entry_dir, "template")?;
        Ok(())
    })();
    if let Err(error) = build_result {
        let _ = std::fs::remove_dir_all(&staging);
        if installed {
            let _ = std::fs::remove_dir_all(&entry_dir);
        }
        return Err(error);
    }
    list_templates(state_dir)?
        .into_iter()
        .find(|entry| entry.name == name)
        .ok_or_else(|| anyhow::anyhow!("template '{name}' was not registered"))
}

pub fn list_templates(state_dir: &Path) -> Result<Vec<SandboxTemplateInfo>> {
    let cache_dir = super::rootfs_cache_dir(state_dir);
    Ok(cache::entries(&cache_dir)?
        .into_iter()
        .filter(|entry| entry.kind == "template")
        .collect())
}

pub fn remove_template(state_dir: &Path, name: &str) -> Result<()> {
    crate::operation::check_cancelled()?;
    validate_name(name)?;
    let cache_dir = super::rootfs_cache_dir(state_dir);
    let kind = cache::entries(&cache_dir)?
        .into_iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.kind);
    match kind.as_deref() {
        None => bail!("sandbox template '{name}' was not found"),
        Some("template") => {}
        _ => bail!("'{name}' is a suite cache entry, not a sandbox template"),
    }
    std::fs::remove_dir_all(cache_dir.join(name))
        .with_context(|| format!("failed to remove template '{name}'"))?;
    cache::unregister(&cache_dir, name)?;
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 63
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains("..")
        || name.chars().any(char::is_control)
    {
        bail!("template name must be a plain name of 1-63 characters");
    }
    Ok(())
}
