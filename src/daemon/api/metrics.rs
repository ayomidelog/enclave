//! The opt-in Prometheus scrape endpoint.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use enclave_protocol::{ApiError, ErrorCode};

use crate::daemon::services::DaemonServices;
use crate::daemon::DaemonConfig;
use crate::metrics::{self, Gauges};
use crate::workspace::WorkspaceStatus;

pub(super) fn scrape(
    config: &DaemonConfig,
    services: &DaemonServices,
) -> Result<Vec<u8>, ApiError> {
    if !config.metrics_enabled {
        return Err(
            ApiError::new(ErrorCode::PathNotFound, "the metrics endpoint is disabled")
                .with_hint("start the daemon with --metrics-enabled or set metrics_enabled = true"),
        );
    }
    let active_workspaces = crate::registry::with_registry(&config.state_dir, |registry| {
        Ok(registry
            .sandboxes
            .values()
            .flat_map(|sandbox| sandbox.workspaces.values())
            .filter(|workspace| {
                matches!(
                    workspace.status,
                    WorkspaceStatus::Starting | WorkspaceStatus::Running | WorkspaceStatus::Paused
                )
            })
            .count() as u64)
    })
    .map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to read the registry for metrics: {error:#}"),
        )
    })?;
    let gauges = Gauges {
        active_workspaces,
        operations_in_flight: services.active_operations.in_flight().len() as u64,
        audit_entries: services.audit.entries(),
        event_buffer_events: services.events.len() as u64,
        reconciler_lag_ms: services.reconciler.lag_ms(),
        reconciler_repairs: services.reconciler.last_repairs(),
        disk_free_bytes: disk_free_bytes(&config.state_dir),
        queue_capacity: crate::daemon::workers::queue_capacities()
            .map(|(class, capacity)| (class, capacity as u64)),
        ..network_gauges(&config.state_dir)
    };
    Ok(metrics::global().render(gauges).into_bytes())
}

/// Scrape-time network gauges. Every source degrades to absent: a
/// down enforcer, an unreadable manifest, or an unparseable timestamp
/// drops its series, never the whole scrape.
fn network_gauges(state_dir: &Path) -> Gauges {
    let mut gauges = Gauges::default();
    // One registry pass maps workspace IPs to names for the
    // insertion and proxy series, and applied docs to generations.
    let (names, applied) = registry_network_maps(state_dir);
    let enforcer_up = crate::network::netd::is_ready();
    for (workspace, generation) in &applied {
        gauges
            .network_enforcer
            .push((workspace.clone(), u64::from(enforcer_up)));
        gauges
            .network_generations
            .push((workspace.clone(), *generation));
    }
    for (ip, v4, v6) in crate::network::netd::insertion_counts() {
        let Some((_, workspace)) = names.get(&ip.to_string()) else {
            continue;
        };
        gauges
            .network_ipset
            .push((workspace.clone(), "v4".to_string(), v4));
        gauges
            .network_ipset
            .push((workspace.clone(), "v6".to_string(), v6));
    }
    if enforcer_up {
        if let Ok(stats) = crate::network::netd::stats_snapshot() {
            for live in &stats.proxy_live {
                let Some((project, workspace)) = names.get(&live.workspace.to_string()) else {
                    continue;
                };
                gauges.network_proxy_live.push((
                    project.clone(),
                    workspace.clone(),
                    live.mode.clone(),
                    live.connections,
                ));
            }
            for handshake in &stats.proxy_handshakes {
                let Some((project, workspace)) = names.get(&handshake.workspace.to_string()) else {
                    continue;
                };
                gauges
                    .network_proxy_handshakes
                    .push(metrics::HandshakeGauge {
                        project: project.clone(),
                        workspace: workspace.clone(),
                        mode: handshake.mode.clone(),
                        count: handshake.count,
                        sum_secs: handshake.sum_micros as f64 / 1_000_000.0,
                        buckets: handshake.buckets.to_vec(),
                    });
            }
        }
    }
    let dir = crate::network::lists::lists_dir(state_dir);
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !crate::network::lists::valid_name(&name) {
                continue;
            }
            let Ok(Some(manifest)) = crate::network::lists::read_manifest(state_dir, &name) else {
                continue;
            };
            let latest = manifest
                .versions
                .iter()
                .max_by_key(|(version, _)| version.parse::<u64>().unwrap_or(0));
            let (entries, age_secs) = match latest {
                Some((_, record)) => (record.entries as u64, list_age_secs(&record.created_at)),
                None => (0, None),
            };
            gauges.network_lists.push(metrics::ListGauge {
                list: name,
                entries,
                age_secs,
                last_update_ok: manifest
                    .feed_state
                    .as_ref()
                    .and_then(|state| state.history.first())
                    .map(|outcome| outcome.ok),
            });
        }
        gauges.network_lists.sort_by(|a, b| a.list.cmp(&b.list));
    }
    gauges
}

/// Workspace IP to (project, workspace), plus (workspace, applied
/// generation) for documented workspaces. One registry pass feeds
/// the insertion, proxy, enforcer, and generation gauges.
type NetworkMaps = (
    std::collections::HashMap<String, (String, String)>,
    Vec<(String, u64)>,
);

fn registry_network_maps(state_dir: &Path) -> NetworkMaps {
    crate::registry::with_registry(state_dir, |registry| {
        let mut names = std::collections::HashMap::new();
        let mut applied = Vec::new();
        for sandbox in registry.sandboxes.values() {
            let project = crate::project::sandbox_project(&sandbox.metadata);
            for workspace in sandbox.workspaces.values() {
                if let Some(ip) = workspace.assigned_ip.as_deref() {
                    names.insert(ip.to_string(), (project.clone(), workspace.name.clone()));
                }
                let path = std::path::Path::new(&workspace.workspace_path);
                if let Ok(Some(doc)) = crate::network::policy_doc::read_applied(path) {
                    applied.push((workspace.name.clone(), doc.generation));
                }
            }
        }
        Ok((names, applied))
    })
    .unwrap_or_default()
}

/// Seconds since the version's `created_at`, or `None` when the
/// timestamp does not parse (older manifests, clock skew into the
/// future reads as age zero rather than failing the scrape).
fn list_age_secs(created_at: &str) -> Option<u64> {
    let created = chrono::DateTime::parse_from_rfc3339(created_at).ok()?;
    let age = chrono::Utc::now()
        .signed_duration_since(created)
        .num_seconds();
    u64::try_from(age).ok()
}

/// Free bytes on the state directory's filesystem, via statvfs.
///
/// A failed stat leaves the gauge absent rather than failing the whole
/// scrape: disk telemetry must not take down the endpoint it feeds.
fn disk_free_bytes(state_dir: &Path) -> Option<u64> {
    let path = CString::new(state_dir.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    stat.f_bsize.checked_mul(stat.f_bavail)
}
