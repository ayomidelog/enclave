//! The daemon's periodic reconciliation of desired state against the host.
//!
//! This is the same repair `doctor --repair` triggers, run on an interval:
//! stale mounts, cgroups, firewall rules, registry drift, and runtime records
//! are brought back in line, and the last run is recorded for health.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Serialize;

use super::services::DaemonServices;
use super::DaemonConfig;

pub(crate) const SHUTDOWN_MARKER: &str = "clean-shutdown";

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct RepairSummary {
    pub unmounted_stale_mounts: usize,
    pub reconciled_runtime_records: usize,
    pub removed_stale_workspace_cgroups: usize,
    pub removed_stale_firewall_rules: usize,
    pub stopped_idle_workspaces: usize,
}

impl RepairSummary {
    fn total(&self) -> usize {
        self.unmounted_stale_mounts
            + self.reconciled_runtime_records
            + self.removed_stale_workspace_cgroups
            + self.removed_stale_firewall_rules
            + self.stopped_idle_workspaces
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StartupReport {
    pub previous_exit_clean: bool,
    pub journals_closed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repaired_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repairs: Option<RepairSummary>,
}

#[derive(Default)]
pub(crate) struct ReconcileState {
    last_run: Mutex<Option<Instant>>,
    last_repairs: Mutex<u64>,
}

impl ReconcileState {
    pub(crate) fn due(&self, interval: Duration) -> bool {
        self.last_run
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_none_or(|at| at.elapsed() >= interval)
    }

    pub(crate) fn lag_ms(&self) -> Option<u64> {
        self.last_run
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .map(|at| at.elapsed().as_millis() as u64)
    }

    pub(crate) fn last_repairs(&self) -> u64 {
        *self
            .last_repairs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn record(&self, repairs: u64) {
        *self
            .last_run
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(Instant::now());
        *self
            .last_repairs
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = repairs;
    }
}

pub(crate) fn reconcile_once(
    config: &DaemonConfig,
    services: &DaemonServices,
) -> Result<RepairSummary> {
    // Streams do not count: an exec stream is in flight for as long as its
    // command runs, which can be hours, and counting it here starved every
    // tick for that long. The global lease below is the real exclusion
    // during the repair run itself.
    if services.active_operations.lifecycle_in_flight() {
        tracing::debug!("reconciler skipped a tick with lifecycle operations in flight");
        return Ok(RepairSummary::default());
    }
    // The global gate is what excludes lifecycle work for the whole run; the
    // check above only avoids a pointless wait when the daemon is visibly
    // busy. Manual repair takes the same gate through dispatch.
    let _global = match services.leases.acquire(super::leases::LeaseScope::Global) {
        Ok(guard) => guard,
        Err(error) => {
            tracing::debug!("reconciler skipped a tick it could not lock for: {error:#}");
            return Ok(RepairSummary::default());
        }
    };
    let daemon = crate::doctor::DaemonState {
        port_publisher: &services.port_publisher,
        active_operations: services.active_operations.as_ref(),
        activity: services.activity.as_ref(),
        policy: services.policy.as_ref(),
        leases: services.leases.as_ref(),
    };
    let report = crate::doctor::repair_doctor_with_policy(
        &config.state_dir,
        &config.socket_path,
        Some(&daemon),
    )?;
    let summary = RepairSummary {
        unmounted_stale_mounts: report.unmounted_stale_mounts,
        reconciled_runtime_records: report.reconciled_runtime_records,
        removed_stale_workspace_cgroups: report.removed_stale_workspace_cgroups,
        removed_stale_firewall_rules: report.removed_stale_firewall_rules,
        stopped_idle_workspaces: report.stopped_idle_workspaces,
    };
    let total = summary.total();
    services.reconciler.record(total as u64);
    if total > 0 {
        tracing::info!(
            unmounted = summary.unmounted_stale_mounts,
            runtime_records = summary.reconciled_runtime_records,
            cgroups = summary.removed_stale_workspace_cgroups,
            firewall_rules = summary.removed_stale_firewall_rules,
            idle_stopped = summary.stopped_idle_workspaces,
            "reconciler repaired host drift"
        );
    }
    Ok(summary)
}

#[cfg(test)]
#[path = "../../tests/src/daemon/reconciler.rs"]
mod tests;

pub(crate) fn state_has_content(state_dir: &std::path::Path) -> bool {
    if crate::registry::with_registry(state_dir, |registry| Ok(!registry.sandboxes.is_empty()))
        .unwrap_or(false)
    {
        return true;
    }
    std::fs::read_dir(state_dir.join("operations"))
        .map(|mut entries| entries.any(|entry| entry.is_ok()))
        .unwrap_or(false)
}
