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
    let sandbox = lease.target.sandbox.as_deref();
    let workspace = lease.target.workspace.as_deref();
    let action = normalize(&lease.on_release.workspaces);
    let mut response = json!({ "lease_id": lease.lease_id, "released": true });

    match action {
        Some("keep") | None => {
            response["action"] = json!("keep");
            if action.is_none() {
                response["warning"] = json!(format!(
                    "unknown on_release action {}; kept",
                    lease.on_release.workspaces
                ));
            }
        }
        Some(action) => {
            response["action"] = json!(action);
            if lease.target.project.is_some() {
                response["result"] = run_for_project(config, services, action, lease);
            } else {
                match request_for(action, sandbox, workspace) {
                    Some(request) => {
                        response["result"] = run(config, services, request, &lease.project);
                    }
                    None => {
                        response["error"] = json!({
                            "code": "INVALID_ARGUMENT",
                            "message": format!("lease release action {action} has no target"),
                        });
                        return response;
                    }
                }
            }
        }
    }

    if let Some(follow_up) = lease.on_release.if_last.as_deref().and_then(normalize) {
        apply_if_last(config, services, lease, follow_up, &mut response);
    } else if lease.on_release.if_last.is_some() {
        response["if_last_warning"] = json!(format!(
            "unknown on_release if_last action {}; skipped",
            lease.on_release.if_last.as_deref().unwrap_or_default()
        ));
    }
    response
}

fn apply_if_last(
    config: &DaemonConfig,
    services: &DaemonServices,
    lease: &LeaseView,
    follow_up: &str,
    response: &mut Value,
) {
    response["if_last"] = json!(follow_up);
    if follow_up == "keep" {
        return;
    }
    let Some(sandbox) = lease.target.sandbox.as_deref() else {
        response["if_last_error"] = json!("if_last needs a sandbox target");
        return;
    };
    let another_live = services
        .lease_manager
        .blocking_lease_in(&lease.project, Some(sandbox), None)
        .is_some()
        || lease.target.workspace.as_deref().is_some_and(|workspace| {
            services
                .lease_manager
                .blocking_lease_in(&lease.project, Some(sandbox), Some(workspace))
                .is_some()
        });
    if another_live {
        response["if_last_skipped"] = json!("another lease is still live");
        return;
    }
    let Some(request) = request_for(follow_up, Some(sandbox), None) else {
        response["if_last_error"] = json!("unreachable");
        return;
    };
    response["if_last_result"] = run(config, services, request, &lease.project);
}

fn request_for(action: &str, sandbox: Option<&str>, workspace: Option<&str>) -> Option<Request> {
    let name = match (action, sandbox, workspace) {
        ("stop", Some(_), Some(_)) => "workspace.stop",
        ("stop", Some(_), None) => "sandbox.stop",
        ("destroy", Some(_), Some(_)) => "workspace.destroy",
        ("destroy", Some(_), None) => "sandbox.destroy",
        ("pause", Some(_), Some(_)) => "workspace.pause",
        ("pause", Some(_), None) => "sandbox.pause",
        _ => return None,
    };
    let mut params = json!({});
    if let Some(sandbox) = sandbox {
        params["sandbox"] = json!(sandbox);
    }
    if let Some(workspace) = workspace {
        params["workspace"] = json!(workspace);
    }
    Some(Request {
        action: name.to_string(),
        params,
        operation_id: Some(operation::new_id()),
        project: None,
    })
}

fn run(
    config: &DaemonConfig,
    services: &DaemonServices,
    mut request: Request,
    project: &str,
) -> Value {
    request.project = Some(project.to_string());
    let shutdown = Arc::new(AtomicBool::new(false));
    match super::dispatch::dispatch(request, config, &shutdown, services, None) {
        Ok(value) => value,
        Err(error) => json!({
            "code": crate::error::code_of(&error).as_str(),
            "message": format!("{error:#}"),
        }),
    }
}

fn run_for_project(
    config: &DaemonConfig,
    services: &DaemonServices,
    action: &str,
    lease: &LeaseView,
) -> Value {
    let workspaces = crate::workspace::list_workspaces(&config.state_dir, None).unwrap_or_default();
    let results = workspaces
        .iter()
        .map(|entry| {
            let outcome = request_for(action, Some(&entry.sandbox_id), Some(&entry.id))
                .map(|request| run(config, services, request, &lease.project))
                .unwrap_or_else(|| {
                    json!({
                        "code": "INVALID_ARGUMENT",
                        "message": format!("lease release action {action} has no target"),
                    })
                });
            json!({
                "sandbox": entry.sandbox_id,
                "workspace": entry.id,
                "result": outcome,
            })
        })
        .collect::<Vec<_>>();
    json!({ "project": lease.project, "workspaces": results })
}

fn normalize(action: &str) -> Option<&str> {
    match action.strip_suffix("_sandbox").unwrap_or(action) {
        "keep" | "stop" | "pause" | "destroy" => {
            Some(action.strip_suffix("_sandbox").unwrap_or(action))
        }
        _ => None,
    }
}

pub(crate) fn is_valid_action(action: &str) -> bool {
    normalize(action).is_some()
}

#[cfg(test)]
#[path = "../../tests/src/daemon/lease_release.rs"]
mod tests;
