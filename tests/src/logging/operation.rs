use tracing_subscriber::prelude::*;

use super::*;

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
