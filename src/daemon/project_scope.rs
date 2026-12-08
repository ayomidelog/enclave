//! Project membership, role, quota, and resource isolation checks.

use anyhow::Result;

use crate::error::{coded, coded_detailed, ErrorCode};
use crate::project::{self, ProjectCatalog};

mod resources;

pub(crate) fn authorize(
    catalog: &ProjectCatalog,
    project: &str,
    uid: u32,
    action: &str,
) -> Result<()> {
    let role = catalog.role_for(project, uid).ok_or_else(|| {
        coded_detailed(
            ErrorCode::ProjectForbidden,
            format!("uid {uid} is not a member of project '{project}'"),
            serde_json::json!({
                "required_capability": action,
                "project": project,
            }),
        )
    })?;
    if !role.allows(action) {
        return Err(coded_detailed(
            ErrorCode::ProjectForbidden,
            format!(
                "project '{}' role '{}' cannot perform {action}",
                project,
                role.as_str()
            ),
            serde_json::json!({
                "required_capability": action,
                "project": project,
                "role": role.as_str(),
            }),
        ));
    }
    Ok(())
}

pub(crate) fn require_default_admin(
    catalog: &ProjectCatalog,
    actor: Option<u32>,
    action: &str,
) -> Result<()> {
    let admin = actor.is_some_and(|uid| {
        catalog.role_for(project::DEFAULT_PROJECT, uid) == Some(crate::project::ProjectRole::Admin)
    });
    if admin {
        return Ok(());
    }
    Err(crate::error::coded_detailed(
        ErrorCode::ProjectForbidden,
        format!("{action} across every project requires an admin of the default project"),
        serde_json::json!({
            "required_capability": action,
            "scope": "all",
            "required_project": project::DEFAULT_PROJECT,
        }),
    ))
}

pub(crate) fn check_request(catalog: &ProjectCatalog, project: &str) -> Result<()> {
    if catalog.check_request(project) {
        Ok(())
    } else {
        Err(coded(
            ErrorCode::RateLimited,
            format!("project '{project}' request quota exceeded"),
        ))
    }
}

pub(crate) fn ensure_resource(
    state_dir: &std::path::Path,
    params: &serde_json::Value,
) -> Result<()> {
    let Some(selector) = params
        .get("sandbox")
        .or_else(|| params.get("sandbox_id"))
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(());
    };
    let found = crate::registry::with_registry(state_dir, |registry| {
        Ok(crate::sandbox::resolve_sandbox_id(registry, selector)
            .ok()
            .and_then(|id| registry.sandboxes.get(&id).cloned()))
    })?;
    let Some(sandbox) = found else {
        return Ok(());
    };
    let project = crate::project::sandbox_project(&sandbox.metadata);
    if project != crate::project::current() {
        return Err(coded(
            ErrorCode::ProjectForbidden,
            format!("sandbox '{selector}' belongs to another project"),
        ));
    }
    Ok(())
}

pub(crate) fn ensure_action_allowed(
    state_dir: &std::path::Path,
    catalog: &ProjectCatalog,
    action: &str,
    params: &serde_json::Value,
) -> Result<()> {
    let project = crate::project::current();
    // Sandbox creation brings a name into the project, so a cross-project
    // match is not a boundary violation; the create path itself rejects
    // duplicates within the project. Workspace creation still resolves its
    // (existing) sandbox through the boundary check.
    if action != "sandbox.create" {
        ensure_resource(state_dir, params)?;
    }
    if project != project::DEFAULT_PROJECT && project::is_host_global_action(action) {
        return Err(coded(
            ErrorCode::PolicyDenied,
            format!("{action} is not available inside shared project '{project}'"),
        ));
    }
    ensure_quota(state_dir, catalog, &project, action, params)?;
    Ok(())
}

fn ensure_quota(
    state_dir: &std::path::Path,
    catalog: &ProjectCatalog,
    project: &str,
    action: &str,
    params: &serde_json::Value,
) -> Result<()> {
    if !matches!(
        action,
        "workspace.create"
            | "workspace.clone"
            | "workspace.start"
            | "workspace.start_many"
            | "workspace.update"
            | "workspace.resize"
            | "template.instantiate"
            | "template.build"
            | "workspace.snapshot"
            | "workspace.snapshot.import"
    ) {
        return Ok(());
    }
    let Some(definition) = catalog.get(project) else {
        return Ok(());
    };
    let quotas = &definition.quotas;
    if quotas.max_workspaces.is_none()
        && quotas.max_running_workspaces.is_none()
        && quotas.max_memory_bytes.is_none()
        && quotas.max_disk_bytes.is_none()
        && quotas.max_cpu_percent.is_none()
        && quotas.max_processes.is_none()
        && quotas.max_snapshots.is_none()
        && quotas.max_templates.is_none()
    {
        return Ok(());
    }
    let usage = project::project_usage(state_dir, catalog, project)?;
    match action {
        "workspace.create" | "workspace.clone" | "template.instantiate" => {
            let added = if action == "workspace.clone" {
                clone_count(params)
            } else {
                1
            };
            if quotas
                .max_workspaces
                .is_some_and(|limit| usage.total_workspaces + added > limit)
            {
                return Err(workspace_capacity(project, &definition));
            }
            // Create starts by default: a create that will run must count
            // against max_running_workspaces here, not only in the resource
            // totals below. Clone/instantiate create stopped workspaces and
            // are guarded at their start actions instead.
            let starts = action == "workspace.create"
                && params
                    .get("start")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true);
            if starts
                && quotas
                    .max_running_workspaces
                    .is_some_and(|limit| usage.running_workspaces + 1 > limit)
            {
                return Err(running_capacity(project, &definition));
            }
        }
        "workspace.start" => {
            let already_running = already_running(state_dir, params)?;
            if quotas
                .max_running_workspaces
                .is_some_and(|limit| usage.running_workspaces >= limit)
                && !already_running
            {
                return Err(running_capacity(project, &definition));
            }
        }
        "workspace.start_many" => {
            let (new_workspaces, not_running) = batch_counts(state_dir, params)?;
            if quotas
                .max_workspaces
                .is_some_and(|limit| usage.total_workspaces + new_workspaces > limit)
            {
                return Err(workspace_capacity(project, &definition));
            }
            if quotas
                .max_running_workspaces
                .is_some_and(|limit| usage.running_workspaces + not_running > limit)
            {
                return Err(running_capacity(project, &definition));
            }
        }
        "template.build" => {
            if quotas
                .max_templates
                .is_some_and(|limit| usage.total_templates >= limit)
            {
                return Err(quota_capacity(
                    project,
                    "template",
                    quotas.max_templates.unwrap_or(0),
                    usage.total_templates + 1,
                ));
            }
        }
        "workspace.snapshot" | "workspace.snapshot.import" => {
            if quotas
                .max_snapshots
                .is_some_and(|limit| usage.total_snapshots >= limit)
            {
                return Err(quota_capacity(
                    project,
                    "snapshot",
                    quotas.max_snapshots.unwrap_or(0),
                    usage.total_snapshots + 1,
                ));
            }
        }
        _ => {}
    }
    resources::ensure_resource_quota(state_dir, project, quotas, &usage, action, params)
}

fn clone_count(params: &serde_json::Value) -> usize {
    params
        .get("names")
        .and_then(serde_json::Value::as_array)
        .map(|names| names.len())
        .unwrap_or(1)
}

fn workspace_capacity(project: &str, definition: &project::SharedProject) -> anyhow::Error {
    coded(
        ErrorCode::Conflict,
        format!(
            "project '{project}' workspace capacity is {} and is already full",
            definition.quotas.max_workspaces.unwrap_or(0)
        ),
    )
}

fn quota_capacity(project: &str, resource: &str, limit: usize, requested: usize) -> anyhow::Error {
    coded(
        ErrorCode::Conflict,
        format!(
            "project '{project}' {resource} capacity is {limit} and the request would use {requested}"
        ),
    )
}

fn running_capacity(project: &str, definition: &project::SharedProject) -> anyhow::Error {
    coded(
        ErrorCode::Conflict,
        format!(
            "project '{project}' running workspace capacity is {} and is already full",
            definition.quotas.max_running_workspaces.unwrap_or(0)
        ),
    )
}

fn batch_counts(state_dir: &std::path::Path, params: &serde_json::Value) -> Result<(usize, usize)> {
    let specs = params
        .get("workspaces")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    crate::registry::with_registry(state_dir, |registry| {
        let mut new_workspaces = 0;
        let mut not_running = 0;
        for spec in &specs {
            let sandbox_selector = spec
                .get("sandbox")
                .or_else(|| spec.get("sandbox_id"))
                .and_then(serde_json::Value::as_str);
            let workspace_selector = spec
                .get("workspace")
                .or_else(|| spec.get("workspace_id"))
                .or_else(|| spec.get("name"))
                .and_then(serde_json::Value::as_str);
            let Some(sandbox_selector) = sandbox_selector else {
                continue;
            };
            let Some(workspace_selector) = workspace_selector else {
                continue;
            };
            let sandbox = crate::sandbox::resolve_sandbox_id(registry, sandbox_selector)
                .ok()
                .and_then(|id| registry.sandboxes.get(&id));
            let workspace = sandbox.and_then(|sandbox| {
                sandbox.workspaces.values().find(|entry| {
                    entry.id == workspace_selector || entry.name == workspace_selector
                })
            });
            match workspace {
                Some(workspace) => {
                    if !workspace.status.is_running() {
                        not_running += 1;
                    }
                }
                None => {
                    new_workspaces += 1;
                    not_running += 1;
                }
            }
        }
        Ok((new_workspaces, not_running))
    })
}

fn already_running(state_dir: &std::path::Path, params: &serde_json::Value) -> Result<bool> {
    let Some(sandbox) = params
        .get("sandbox")
        .or_else(|| params.get("sandbox_id"))
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(false);
    };
    let Some(workspace) = params
        .get("workspace")
        .or_else(|| params.get("workspace_id"))
        .and_then(serde_json::Value::as_str)
    else {
        return Ok(false);
    };
    crate::registry::with_registry(state_dir, |registry| {
        Ok(crate::sandbox::resolve_sandbox_id(registry, sandbox)
            .ok()
            .and_then(|id| registry.sandboxes.get(&id))
            .is_some_and(|sandbox| {
                sandbox.workspaces.values().any(|entry| {
                    (entry.id == workspace || entry.name == workspace) && entry.status.is_running()
                })
            }))
    })
}

#[cfg(test)]
#[path = "../../tests/src/daemon/project_scope.rs"]
mod tests;
