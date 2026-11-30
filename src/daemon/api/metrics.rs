//! The opt-in Prometheus scrape endpoint.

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
    };
    Ok(metrics::global().render(gauges).into_bytes())
}
