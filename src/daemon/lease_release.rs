//! Applying a lease's `on_release` policy outside the release request.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::operation;
use crate::protocol::Request;

use super::lease_manager::LeaseView;
use super::services::DaemonServices;
use super::DaemonConfig;

pub(crate) fn release(
    config: &DaemonConfig,
    services: &DaemonServices,
    lease: &LeaseView,
) -> Value {
    let action = lease.on_release.workspaces.clone();
    if action == "keep" {
        return json!({ "lease_id": lease.lease_id, "released": true, "action": "keep" });
    }
    if action != "stop" && action != "destroy" && action != "pause" {
        return json!({
            "lease_id": lease.lease_id,
            "released": true,
            "action": "keep",
            "warning": format!("unknown on_release action {action}; kept"),
        });
    }
    if lease.on_release.if_last.as_deref() == Some("if_last")
        && services
            .lease_manager
            .blocking_lease_in(
                &lease.project,
                lease.target.sandbox.as_deref(),
                lease.target.workspace.as_deref(),
            )
            .is_some()
    {
        return json!({
            "lease_id": lease.lease_id,
            "released": true,
            "action": "keep",
            "because": "another lease is still live",
        });
    }
    let request = match (
        action.as_str(),
        lease.target.sandbox.as_deref(),
        lease.target.workspace.as_deref(),
    ) {
        ("stop", Some(sandbox), Some(workspace)) => Request {
            action: "workspace.stop".to_string(),
            params: json!({ "sandbox": sandbox, "workspace": workspace }),
            operation_id: Some(operation::new_id()),
            project: Some(lease.project.clone()),
        },
        ("stop", Some(sandbox), None) => Request {
            action: "sandbox.stop".to_string(),
            params: json!({ "sandbox": sandbox }),
            operation_id: Some(operation::new_id()),
            project: Some(lease.project.clone()),
        },
        ("destroy", Some(sandbox), Some(workspace)) => Request {
            action: "workspace.destroy".to_string(),
            params: json!({ "sandbox": sandbox, "workspace": workspace }),
            operation_id: Some(operation::new_id()),
            project: Some(lease.project.clone()),
        },
        ("destroy", Some(sandbox), None) => Request {
            action: "sandbox.destroy".to_string(),
            params: json!({ "sandbox": sandbox }),
            operation_id: Some(operation::new_id()),
            project: Some(lease.project.clone()),
        },
        ("pause", Some(sandbox), None) => Request {
            action: "sandbox.pause".to_string(),
            params: json!({ "sandbox": sandbox }),
            operation_id: Some(operation::new_id()),
            project: Some(lease.project.clone()),
        },
        ("pause", _, Some(_)) => {
            return json!({
                "lease_id": lease.lease_id,
                "released": true,
                "action": action,
                "error": {
                    "code": "UNSUPPORTED_CAPABILITY",
                    "message": "workspace pause is not available; stop the workspace instead",
                },
            })
        }
        _ => {
            return json!({
                "lease_id": lease.lease_id,
                "released": true,
                "action": action,
                "error": {
                    "code": "INVALID_ARGUMENT",
                    "message": format!("lease release action {action} has no target"),
                },
            })
        }
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    match super::dispatch::dispatch(request, config, &shutdown, services, None) {
        Ok(value) => json!({
            "lease_id": lease.lease_id,
            "released": true,
            "action": action,
            "result": value,
        }),
        Err(error) => json!({
            "lease_id": lease.lease_id,
            "released": true,
            "action": action,
            "error": {
                "code": crate::error::code_of(&error).as_str(),
                "message": format!("{error:#}"),
            },
        }),
    }
}
