use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use crate::project::{self, ProjectRole};

use super::handlers::Env;

pub(super) fn list(env: &Env<'_>) -> Result<Value, ApiError> {
    let current = project::current();
    let uid = crate::operation::actor().unwrap_or(0);
    let sees_all = current == project::DEFAULT_PROJECT
        && env.services.projects.role_for(&current, uid) == Some(ProjectRole::Admin);
    let projects = env
        .services
        .projects
        .list()
        .into_iter()
        .filter(|definition| sees_all || definition.name == current)
        .map(|definition| view(env, definition))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Value::Array(projects))
}

pub(super) fn get(name: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let current = project::current();
    let uid = crate::operation::actor().unwrap_or(0);
    let sees_all = current == project::DEFAULT_PROJECT
        && env.services.projects.role_for(&current, uid) == Some(ProjectRole::Admin);
    if current != name && !sees_all {
        return Err(not_found(name));
    }
    let definition = env
        .services
        .projects
        .get(name)
        .ok_or_else(|| not_found(name))?;
    view(env, definition)
}

pub(super) fn create(body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    if project::current() != project::DEFAULT_PROJECT {
        return Err(ApiError::new(
            ErrorCode::PolicyDenied,
            "projects can only be created from the default project",
        ));
    }
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'name'"))?;
    let quotas = quota_from_body(body)?;
    let creator = crate::operation::actor().unwrap_or(0);
    let definition = env
        .services
        .projects
        .create(name, quotas, Some(creator))
        .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
    view(env, definition)
}

pub(super) fn remove(name: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    if name == project::DEFAULT_PROJECT {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "the default project cannot be removed",
        ));
    }
    can_manage(name, env)?;
    let usage = project::project_usage(&env.config.state_dir, &env.services.projects, name)
        .map_err(internal)?;
    if usage.total_sandboxes > 0 {
        return Err(ApiError::new(
            ErrorCode::WorkspaceAtCapacity,
            format!(
                "project '{name}' still has {} sandboxes",
                usage.total_sandboxes
            ),
        ));
    }
    let removed = env.services.projects.remove(name).map_err(internal)?;
    serde_json::to_value(json!({ "name": name, "removed": removed })).map_err(serde_error)
}

pub(super) fn set_role(
    name: &str,
    uid: u32,
    body: &Value,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    can_manage(name, env)?;
    let role = body
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'role'"))?;
    let role = ProjectRole::parse(role)
        .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
    let definition = env
        .services
        .projects
        .set_role(name, uid, role)
        .map_err(internal)?;
    view(env, definition)
}

pub(super) fn remove_role(name: &str, uid: u32, env: &Env<'_>) -> Result<Value, ApiError> {
    can_manage(name, env)?;
    let definition = env
        .services
        .projects
        .remove_role(name, uid)
        .map_err(internal)?;
    view(env, definition)
}

pub(super) fn usage(name: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    get(name, env)?;
    let usage = project::project_usage(&env.config.state_dir, &env.services.projects, name)
        .map_err(internal)?;
    serde_json::to_value(usage).map_err(serde_error)
}

fn view(env: &Env<'_>, definition: project::SharedProject) -> Result<Value, ApiError> {
    let usage = project::project_usage(
        &env.config.state_dir,
        &env.services.projects,
        &definition.name,
    )
    .map_err(internal)?;
    serde_json::to_value(json!({
        "name": definition.name,
        "created_at": definition.created_at,
        "quotas": definition.quotas,
        "members": definition.members,
        "usage": usage,
    }))
    .map_err(serde_error)
}

fn quota_from_body(body: &Value) -> Result<project::ProjectQuotas, ApiError> {
    fn number<T>(body: &Value, name: &str) -> Result<Option<T>, ApiError>
    where
        T: TryFrom<u64>,
    {
        let Some(value) = body.get(name) else {
            return Ok(None);
        };
        let raw = value.as_u64().ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("{name} must be a number"),
            )
        })?;
        let parsed = T::try_from(raw).map_err(|_| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("{name} is out of range"),
            )
        })?;
        Ok(Some(parsed))
    }
    let quotas = project::ProjectQuotas {
        max_workspaces: number::<usize>(body, "max_workspaces")?,
        max_running_workspaces: number::<usize>(body, "max_running_workspaces")?,
        max_requests_per_minute: number::<u64>(body, "max_requests_per_minute")?,
    };
    for (name, value) in [
        ("max_workspaces", quotas.max_workspaces),
        ("max_running_workspaces", quotas.max_running_workspaces),
    ] {
        if value == Some(0) {
            return Err(ApiError::new(
                ErrorCode::InvalidArgument,
                format!("{name} must be at least 1"),
            ));
        }
    }
    if quotas.max_requests_per_minute == Some(0) {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "max_requests_per_minute must be at least 1",
        ));
    }
    Ok(quotas)
}

fn can_manage(name: &str, env: &Env<'_>) -> Result<(), ApiError> {
    let current = project::current();
    if current != project::DEFAULT_PROJECT && current != name {
        return Err(not_found(name));
    }
    let uid = crate::operation::actor().unwrap_or(0);
    let role = env.services.projects.role_for(name, uid);
    if role != Some(ProjectRole::Admin) {
        return Err(ApiError::new(
            ErrorCode::ProjectForbidden,
            format!("admin role is required for project '{name}'"),
        ));
    }
    Ok(())
}

fn not_found(name: &str) -> ApiError {
    ApiError::new(
        ErrorCode::ProjectForbidden,
        format!("project '{name}' was not found or is not visible to this caller"),
    )
    .with_details(json!({ "project": name }))
}

fn serde_error(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, format!("{error:#}"))
}

fn internal(error: anyhow::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, format!("{error:#}"))
}
