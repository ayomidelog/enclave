//! Bootstrap methods contributed by plugins.
//!
//! A sandbox created with `plugin:<name>` asks that plugin to fill a fresh
//! rootfs instead of running debootstrap. The plugin builds into a staging
//! directory under its own data directory, where the sandbox allows writes;
//! the daemon then rewrites absolute symlinks to root-relative equivalents,
//! validates the tree — entry types, entry count, and symlink containment —
//! and installs it at the sandbox rootfs path. Validation is about safety,
//! not bootability: a tree that passes but cannot boot fails later with the
//! usual start error.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

const MAX_ROOTFS_ENTRIES: usize = 1_000_000;
const MAX_SYMLINK_HOPS: usize = 40;

/// Populate `rootfs_dir` through the named bootstrap plugin.
pub fn build(
    state_dir: &Path,
    plugin: &str,
    image: &str,
    rootfs_dir: &Path,
) -> Result<crate::sandbox::BootstrapOutcome> {
    let plugins = super::list(state_dir)?;
    let plugin = plugins
        .iter()
        .find(|candidate| {
            candidate.enabled && candidate.kind == "bootstrap" && candidate.name == plugin
        })
        .ok_or_else(|| {
            crate::error::coded(
                crate::error::ErrorCode::PluginUnavailable,
                format!("bootstrap plugin '{plugin}' is not installed or not enabled"),
            )
        })?;
    let staging = super::staging::staging_path(state_dir, plugin, "bootstrap")?;
    let result = (|| {
        let response = super::invoke(
            state_dir,
            plugin,
            "bootstrap.build",
            &serde_json::json!({
                "image": image,
                "path": staging.to_string_lossy(),
            }),
        )?;
        if let Some(error) = response.get("error") {
            bail!(
                "bootstrap plugin {} returned an error: {error}",
                plugin.name
            );
        }
        let root = super::staging::validate_staging(
            state_dir,
            plugin,
            &staging,
            "bootstrap staging path",
        )?;
        rewrite_absolute_symlinks(&root, &plugin.name)?;
        validate_rootfs_tree(&root, &plugin.name)?;
        if fs::read_dir(&root)
            .with_context(|| format!("failed to read {}", root.display()))?
            .next()
            .is_none()
        {
            bail!("bootstrap plugin {} produced an empty rootfs", plugin.name);
        }
        crate::sandbox::copy_rootfs_tree(&root, rootfs_dir).with_context(|| {
            format!(
                "failed to install rootfs from {} to {}",
                root.display(),
                rootfs_dir.display()
            )
        })?;
        Ok(crate::sandbox::BootstrapOutcome::local())
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Reject trees the installer must never see: runaway entry counts, sockets
/// and other non-rootfs types, and symlinks that resolve outside the tree.
///
/// Every symlink is resolved component by component from the staging root,
/// following intermediate links the way the kernel would, so neither an
/// absolute target nor a `..` chain nor a link-to-link hop can smuggle a path
/// that the daemon's host-side writes would follow outside the rootfs.
pub(crate) fn validate_rootfs_tree(root: &Path, plugin: &str) -> Result<()> {
    let mut stack = vec![root.to_path_buf()];
    let mut entries = 0usize;
    while let Some(path) = stack.pop() {
        for entry in
            fs::read_dir(&path).with_context(|| format!("failed to read {}", path.display()))?
        {
            let entry = entry?;
            entries += 1;
            if entries > MAX_ROOTFS_ENTRIES {
                bail!("bootstrap plugin {plugin} returned more than {MAX_ROOTFS_ENTRIES} entries");
            }
            let entry_path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed to stat {}", entry_path.display()))?;
            if file_type.is_symlink() {
                resolve_within(root, &entry_path, plugin)?;
            } else if file_type.is_dir() {
                stack.push(entry_path);
            } else if !(file_type.is_file()
                || file_type.is_fifo()
                || file_type.is_char_device()
                || file_type.is_block_device())
            {
                bail!(
                    "bootstrap plugin {plugin} returned unsupported entry {}",
                    entry_path.display()
                );
            }
        }
    }
    Ok(())
}

/// Rewrite absolute symlinks to root-relative equivalents.
///
/// Real images use absolute links (`/sbin/tool -> /bin/busybox`), which are
/// safe inside the container but would escape the tree under host-side path
/// joins. Each link is re-pointed at the same file through a relative path
/// computed from its fully resolved parent directory, so an ancestor link of
/// a different depth cannot skew it; the result resolves identically at
/// runtime and stays contained on the host.
pub(crate) fn rewrite_absolute_symlinks(root: &Path, plugin: &str) -> Result<()> {
    let mut links = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        for entry in
            fs::read_dir(&path).with_context(|| format!("failed to read {}", path.display()))?
        {
            let entry = entry?;
            let entry_path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed to stat {}", entry_path.display()))?;
            if file_type.is_symlink() {
                let target = fs::read_link(&entry_path)
                    .with_context(|| format!("failed to read symlink {}", entry_path.display()))?;
                if target.is_absolute() {
                    links.push(entry_path);
                }
            } else if file_type.is_dir() {
                stack.push(entry_path);
            }
        }
    }
    for link in links {
        let target = fs::read_link(&link)
            .with_context(|| format!("failed to read symlink {}", link.display()))?;
        let parent = link.parent().unwrap_or(root);
        let resolved = resolve_path(root, parent, plugin, AbsoluteTarget::Root)?;
        let to = root.join(target.strip_prefix("/").unwrap_or(&target));
        let relative = relative_path(&resolved, &to);
        fs::remove_file(&link)
            .with_context(|| format!("failed to replace symlink {}", link.display()))?;
        std::os::unix::fs::symlink(&relative, &link)
            .with_context(|| format!("failed to replace symlink {}", link.display()))?;
    }
    Ok(())
}

/// The relative path from directory `from` to path `to`, both absolute.
fn relative_path(from: &Path, to: &Path) -> std::path::PathBuf {
    let mut from = from.components().peekable();
    let mut to = to.components().peekable();
    loop {
        match (from.peek(), to.peek()) {
            (Some(first), Some(second)) if first == second => {
                from.next();
                to.next();
            }
            _ => break,
        }
    }
    let mut relative = std::path::PathBuf::new();
    for _ in from {
        relative.push("..");
    }
    for component in to {
        relative.push(component.as_os_str());
    }
    if relative.as_os_str().is_empty() {
        relative.push(".");
    }
    relative
}

/// How an absolute symlink target resolves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AbsoluteTarget {
    /// Reject the tree: final validation, where no absolute link may remain.
    Reject,
    /// Join the target onto the staging root: rewriting, where an ancestor
    /// may legitimately still be absolute.
    Root,
}

fn resolve_within(root: &Path, path: &Path, plugin: &str) -> Result<()> {
    resolve_path(root, path, plugin, AbsoluteTarget::Reject)?;
    Ok(())
}

fn resolve_path(
    root: &Path,
    path: &Path,
    plugin: &str,
    absolute: AbsoluteTarget,
) -> Result<PathBuf> {
    let rel = path
        .strip_prefix(root)
        .with_context(|| format!("{} is not under the bootstrap staging root", path.display()))?;
    let mut queue: VecDeque<OsString> = rel
        .components()
        .map(|component| component.as_os_str().to_os_string())
        .collect();
    let mut resolved = root.to_path_buf();
    let mut hops = 0usize;
    let escape = |target: &Path| {
        anyhow::anyhow!(
            "bootstrap plugin {plugin} returned symlink {} escaping the rootfs through {}",
            path.display(),
            target.display()
        )
    };
    // Every queue item holds exactly one component: initial entries come from
    // splitting the relative path, and symlink targets are spliced back one
    // component at a time.
    while let Some(component) = queue.pop_front() {
        let Some(part) = Path::new(&component).components().next() else {
            continue;
        };
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if resolved == *root {
                    return Err(escape(&resolved));
                }
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                let metadata = match fs::symlink_metadata(&resolved) {
                    Ok(metadata) => metadata,
                    // A dangling target stays inside the tree by
                    // construction; the install copies it as-is.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("failed to stat {}", resolved.display()));
                    }
                };
                if !metadata.file_type().is_symlink() {
                    continue;
                }
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    bail!(
                        "bootstrap plugin {plugin} returned symlink {} with too many hops",
                        path.display()
                    );
                }
                let target = fs::read_link(&resolved)
                    .with_context(|| format!("failed to read symlink {}", resolved.display()))?;
                if target.is_absolute() {
                    if absolute == AbsoluteTarget::Reject {
                        return Err(escape(&target));
                    }
                    resolved = root.to_path_buf();
                    let stripped = target.strip_prefix("/").unwrap_or(&target);
                    for part in stripped.components().rev() {
                        queue.push_front(part.as_os_str().to_os_string());
                    }
                    continue;
                }
                resolved.pop();
                for part in target.components().rev() {
                    queue.push_front(part.as_os_str().to_os_string());
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(escape(Path::new(&component)));
            }
        }
        debug_assert!(
            resolved == *root || resolved.starts_with(root),
            "link resolution escaped the staging root"
        );
    }
    Ok(resolved)
}
