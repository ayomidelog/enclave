//! The background activity sweep.
//!
//! The sweep is deliberately a daemon loop rather than a request path. It wakes
//! on a bounded interval, asks the activity service for work that is genuinely
//! idle, and uses the same lifecycle functions a CLI stop or destroy would use.
//! A lease held by an in-flight request is checked immediately before each
//! action, so a request that arrives during a sweep wins over an idle decision.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use enclave_protocol::EventType;

use crate::workspace::activity_service;
use crate::workspace::WorkspaceStatus;

use super::leases::LeaseScope;
use super::services::DaemonServices;
use super::DaemonConfig;

/// Spawn the sweeper. The returned handle is joined during daemon shutdown.
pub(super) fn spawn(
    config: DaemonConfig,
    services: DaemonServices,
    shutdown: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("enclave-idle-sweeper".to_string())
        .spawn(move || {
            let interval = services.policy.sweep_interval;
            let enabled = services.policy.sweep_enabled;
            while !shutdown.load(Ordering::SeqCst) {
                if enabled {
                    if let Err(error) = sweep(&config, &services) {
                        tracing::warn!("idle sweep failed: {error:#}");
                    }
                } else {
                    // Sweeping disabled stops idle eviction, not lease
                    // expiry: TTL leases still lapse on schedule and their
                    // on_release actions still run.
                    expire_leases(&config, &services);
                }
                wait_or_shutdown(interval, &shutdown);
            }
        })
        .map_err(|error| anyhow::anyhow!("failed to spawn the idle sweeper: {error}"))
}

mod fqdn;
mod phases;
mod snapshots;
mod sweep;

pub(super) use fqdn::refresh_fqdn_policies;
#[cfg(test)]
pub(super) use phases::sweep_project;
pub(super) use phases::{
    destroy_expired, expire_leases, purge_jobs, reap_jobs, refresh_jobs, stop_idle,
};
pub(super) use snapshots::retain_snapshots;
#[cfg(test)]
pub(super) use snapshots::{auto_snapshot_due, disk_pressured};
pub(crate) use sweep::sweep;
#[cfg(test)]
pub(crate) use sweep::sweep_at;
pub(super) use sweep::wait_or_shutdown;

#[cfg(test)]
#[path = "../../../tests/src/daemon/sweeper.rs"]
mod tests;
