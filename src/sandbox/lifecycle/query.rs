use super::*;

use crate::sandbox::RootfsTier;

/// Cached rootfs usage, because `sandbox_status` runs before and after every
/// up/down and a full tree walk costs tens of milliseconds each time. Usage is
/// informational, so a value up to [`USAGE_CACHE_TTL`] old is acceptable; the
/// cache is keyed by rootfs path, which is stable for a sandbox's lifetime.
static USAGE_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, (u64, std::time::Instant)>>,
> = std::sync::OnceLock::new();
const USAGE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(10);

fn usage_cache() -> &'static std::sync::Mutex<
    std::collections::HashMap<std::path::PathBuf, (u64, std::time::Instant)>,
> {
    USAGE_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub(crate) fn cached_dir_size(path: &Path) -> Result<u64> {
    let now = std::time::Instant::now();
    if let Ok(cache) = usage_cache().lock() {
        if let Some((size, at)) = cache.get(path) {
            if now.duration_since(*at) < USAGE_CACHE_TTL {
                return Ok(*size);
            }
        }
    }
    let _timer = crate::perf::Timer::new("sandbox.status.dir_size");
    let size = dir_size(path)?;
    if let Ok(mut cache) = usage_cache().lock() {
        // Evict anything stale on the way in so a long-lived daemon does not
        // grow this map one entry per rootfs path it ever saw.
        cache.retain(|_, (_, at)| now.duration_since(*at) < USAGE_CACHE_TTL);
        cache.insert(path.to_path_buf(), (size, now));
    }
    Ok(size)
}

pub fn list_sandbox_items(state_dir: &Path) -> Result<Vec<SandboxListItem>> {
    list_sandbox_items_in(state_dir, Some(crate::project::current().as_str()))
}

pub fn list_all_sandbox_items(state_dir: &Path) -> Result<Vec<SandboxListItem>> {
    list_sandbox_items_in(state_dir, None)
}

fn list_sandbox_items_in(state_dir: &Path, project: Option<&str>) -> Result<Vec<SandboxListItem>> {
    ensure_registry(state_dir)?;
    with_registry(state_dir, |registry| {
        let mut items = Vec::new();
        for entry in registry.sandboxes.values() {
            let mut metadata = entry.metadata.clone();
            normalize_sandbox_metadata(&mut metadata);
            if let Some(project) = project {
                if crate::project::sandbox_project(&metadata) != project {
                    continue;
                }
            }
            let project = crate::project::sandbox_project(&metadata);
            items.push(SandboxListItem {
                id: metadata.id,
                name: metadata.name,
                status: metadata.status,
                workspace_count: entry.workspaces.len(),
                project,
            });
        }
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    })
}

pub fn sandbox_status(state_dir: &Path, selector: &str) -> Result<SandboxStatusReport> {
    sandbox_status_usage(state_dir, selector, true)
}

/// Like [`sandbox_status`], but the caller only needs the state fields: disk
/// usage reports 0 instead of walking the rootfs tree. Internal before/after
/// probes on the up/down path use this; the client-visible status keeps the
/// measured value.
pub fn sandbox_status_light(state_dir: &Path, selector: &str) -> Result<SandboxStatusReport> {
    sandbox_status_usage(state_dir, selector, false)
}

fn sandbox_status_usage(
    state_dir: &Path,
    selector: &str,
    include_usage: bool,
) -> Result<SandboxStatusReport> {
    with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, selector)?;
        let entry = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", selector))?;
        let mut metadata = entry.metadata.clone();
        normalize_sandbox_metadata(&mut metadata);

        let usage = if include_usage {
            cached_dir_size(Path::new(&metadata.rootfs_path))?
        } else {
            0
        };
        Ok(SandboxStatusReport {
            id: metadata.id.clone(),
            name: metadata.name.clone(),
            created_at: metadata.created_at.clone(),
            status: metadata.status.clone(),
            rootfs_path: metadata.rootfs_path.clone(),
            // The tier is the durable choice made when the sandbox was created, and
            // the base path is what the shared tier shares. Both are read from the
            // metadata rather than probed, because the overlay is mounted for the whole
            // life of a running sandbox and absent while it is stopped: a probe would
            // report a different tier for the same sandbox depending on whether it
            // happened to be running.
            rootfs_tier: if metadata.rootfs_lower_path.is_some() {
                RootfsTier::SharedOverlay
            } else {
                RootfsTier::Copied
            },
            rootfs_lower_path: metadata.rootfs_lower_path.clone(),
            rootfs_disk_usage_bytes: usage,
            workspace_count: entry.workspaces.len(),
            limits: metadata.limits.clone(),
        })
    })
}
