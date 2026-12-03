use tracing_subscriber::prelude::*;

use super::*;

#[test]
fn lines_carry_phase_duration_and_error_code() {
    let subscriber = tracing_subscriber::registry().with(OperationLogLayer);
    tracing::subscriber::with_default(subscriber, || {
        let id = format!("operation-fields-{}", uuid::Uuid::new_v4());
        crate::operation::set_current(Some(id.clone()));
        crate::operation::track_progress(&id, "starting");
        tracing::info!("first");
        crate::operation::track_progress(&id, "running");
        tracing::error!(error_code = "OPERATION_CANCELLED", "cancelled");
        crate::operation::untrack_progress(&id);
        tracing::info!("last");
        crate::operation::set_current(None);

        let lines = get(&id);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].phase.as_deref(), Some("starting"));
        assert!(lines[0].duration_ms.is_some());
        assert_eq!(lines[0].error_code, None);
        assert_eq!(lines[1].phase.as_deref(), Some("running"));
        assert_eq!(lines[1].error_code.as_deref(), Some("OPERATION_CANCELLED"));
        assert!(!lines[1].fields.contains_key("error_code"));
        assert_eq!(lines[2].phase, None);
    });
}

#[test]
fn only_events_from_the_current_operation_are_captured() {
    let subscriber = tracing_subscriber::registry().with(OperationLogLayer);
    tracing::subscriber::with_default(subscriber, || {
        let id = format!("operation-logs-{}", uuid::Uuid::new_v4());
        crate::operation::set_current(Some(id.clone()));
        tracing::info!(sandbox = "demo", "captured");
        crate::operation::set_current(None);
        tracing::info!("not captured");

        let lines = get(&id);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].message, "captured");
        assert_eq!(lines[0].fields["sandbox"], "demo");
    });
}
