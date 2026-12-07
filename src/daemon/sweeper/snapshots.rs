use super::*;

/// Take due scheduled snapshots and enforce per-workspace retention. Expired
/// snapshots always go; count retention applies where configured, and a disk
/// under pressure keeps one snapshot per workspace. Pins are never touched.
pub(crate) fn retain_snapshots(
    config: &DaemonConfig,
    services: &DaemonServices,
    now: chrono::DateTime<chrono::Utc>,
) {
    let workspaces = match crate::workspace::list_workspaces(&config.state_dir, None) {
        Ok(workspaces) => workspaces,
        Err(error) => {
            tracing::warn!("snapshot retention could not list workspaces: {error:#}");
            return;
        }
    };
    let pressured = disk_pressured(&config.state_dir, config.snapshot_high_water_percent);
    if pressured {
        tracing::warn!(
            "state disk is over the snapshot high-water mark; retaining one snapshot per workspace"
        );
    }
    for workspace in workspaces {
        let _lease = match services.leases.acquire(LeaseScope::Workspace {
            sandbox: workspace.sandbox_id.clone(),
            workspace: workspace.id.clone(),
        }) {
            Ok(lease) => lease,
            Err(_) => continue,
        };
        let current = match crate::workspace::workspace_metadata(
            &config.state_dir,
            &workspace.sandbox_id,
            &workspace.id,
        ) {
            Ok(current) => current,
            Err(_) => continue,
        };
        if let Some(interval) = current.snapshot_policy.auto_interval_secs {
            if auto_snapshot_due(current.last_auto_snapshot_at.as_deref(), interval, now) {
                let name = format!("auto-scheduled-{}", now.format("%Y%m%d%H%M%S"));
                match crate::workspace::create_workspace_snapshot_with_options(
                    &config.state_dir,
                    &current.sandbox_id,
                    &current.id,
                    Some(&name),
                    crate::workspace::SnapshotOptions {
                        labels: BTreeMap::from([("auto".to_string(), "scheduled".to_string())]),
                        ..crate::workspace::SnapshotOptions::default()
                    },
                ) {
                    Ok(_) => {
                        if let Err(error) = crate::workspace::record_auto_snapshot_at(
                            &config.state_dir,
                            &current.sandbox_id,
                            &current.id,
                            &now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        ) {
                            tracing::warn!(
                                workspace = %current.id,
                                "failed to record scheduled snapshot time: {error:#}"
                            );
                        }
                    }
                    Err(error) => tracing::warn!(
                        workspace = %current.id,
                        "scheduled snapshot failed: {error:#}"
                    ),
                }
            }
        }
        let keep = if pressured {
            1
        } else {
            match current.snapshot_policy.retain_latest {
                Some(keep) => keep,
                None => continue,
            }
        };
        match crate::workspace::gc_workspace_snapshots(
            &config.state_dir,
            &current.sandbox_id,
            &current.id,
            keep,
            None,
        ) {
            Ok(removed) => {
                if !removed.is_empty() {
                    tracing::info!(
                        workspace = %current.id,
                        removed = removed.len(),
                        "snapshot retention collected old snapshots"
                    );
                }
            }
            Err(error) => tracing::warn!(
                workspace = %current.id,
                "snapshot retention failed: {error:#}"
            ),
        }
    }
}

pub(crate) fn auto_snapshot_due(
    last: Option<&str>,
    interval_secs: u64,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    if interval_secs == 0 {
        return false;
    }
    let Some(last) = last.and_then(|at| {
        chrono::DateTime::parse_from_rfc3339(at)
            .ok()
            .map(|time| time.with_timezone(&chrono::Utc))
    }) else {
        return true;
    };
    (now - last).num_seconds() >= interval_secs as i64
}

pub(crate) fn disk_pressured(state_dir: &std::path::Path, high_water_percent: u8) -> bool {
    if high_water_percent == 0 || high_water_percent > 100 {
        return false;
    }
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let path = match std::ffi::CString::new(state_dir.as_os_str().as_bytes()) {
        Ok(path) => path,
        Err(_) => return false,
    };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return false;
    }
    if stat.f_blocks == 0 {
        return false;
    }
    let used_percent = (stat.f_blocks - stat.f_bavail) as f64 / stat.f_blocks as f64 * 100.0;
    used_percent >= high_water_percent as f64
}
