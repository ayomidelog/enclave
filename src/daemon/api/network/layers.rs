use super::*;

/// `GET /v1/network/layers/system`: the stored system layer document,
/// or null when none governs.
pub(crate) fn system_layer_show(state_dir: &std::path::Path) -> Result<Value, ApiError> {
    match crate::network::layers::read_system(state_dir).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot read system layer: {error:#}"),
        )
    })? {
        Some(doc) => Ok(serde_json::to_value(doc).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("cannot render system layer: {error}"),
            )
        })?),
        None => Ok(Value::Null),
    }
}

/// `PUT /v1/network/layers/system`: store `{"layer": ...}` as the
/// system layer and re-apply every documented workspace. Malformed
/// layers are `INVALID_ARGUMENT`; nothing stores on failure.
pub(crate) fn system_layer_set(
    state_dir: &std::path::Path,
    body: &Value,
) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    crate::network::layers::require_system_approval(state_dir, body)
        .map_err(|error| invalid(format!("{error:#}")))?;
    let layer_value = body
        .get("layer")
        .ok_or_else(|| invalid("missing 'layer'".to_string()))?;
    let layer: enclave_netpolicy::policy::RawLayerDocument =
        serde_json::from_value(layer_value.clone())
            .map_err(|error| invalid(format!("malformed layer document: {error}")))?;
    let doc = crate::network::layers::store_system(state_dir, layer)
        .map_err(|error| invalid(format!("{error:#}")))?;
    crate::workspace::reapply_all_documented(state_dir);
    serde_json::to_value(&doc).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot render system layer: {error}"),
        )
    })
}

/// `DELETE /v1/network/layers/system`: clear governance and re-apply
/// every documented workspace back to its own document.
pub(crate) fn system_layer_clear(
    state_dir: &std::path::Path,
    body: &Value,
) -> Result<Value, ApiError> {
    crate::network::layers::require_system_approval(state_dir, body)
        .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
    let cleared = crate::network::layers::clear_system(state_dir).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot clear system layer: {error:#}"),
        )
    })?;
    crate::workspace::reapply_all_documented(state_dir);
    Ok(json!({ "cleared": cleared.is_some() }))
}

/// `GET /v1/network/layers/project?project=`: the stored project
/// layer, or null when none governs. Defaults to the default
/// project.
pub(crate) fn project_layer_show(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    crate::project::validate_shared_project_name(project).map_err(|error| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid 'project': {error:#}"),
        )
    })?;
    match crate::network::layers::read_project(state_dir, project).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot read project layer: {error:#}"),
        )
    })? {
        Some(doc) => Ok(serde_json::to_value(doc).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("cannot render project layer: {error}"),
            )
        })?),
        None => Ok(Value::Null),
    }
}

/// `PUT /v1/network/layers/project?project=`: store `{"layer": ...}`
/// as the project layer and re-apply the project's documented
/// workspaces. Malformed layers are `INVALID_ARGUMENT`.
pub(crate) fn project_layer_set(
    state_dir: &std::path::Path,
    body: &Value,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    crate::project::validate_shared_project_name(project).map_err(|error| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid 'project': {error:#}"),
        )
    })?;
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    let layer_value = body
        .get("layer")
        .ok_or_else(|| invalid("missing 'layer'".to_string()))?;
    let layer: enclave_netpolicy::policy::RawLayerDocument =
        serde_json::from_value(layer_value.clone())
            .map_err(|error| invalid(format!("malformed layer document: {error}")))?;
    let doc = crate::network::layers::store_project(state_dir, project, layer)
        .map_err(|error| invalid(format!("{error:#}")))?;
    crate::workspace::reapply_project_documented(state_dir, project);
    serde_json::to_value(&doc)
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("cannot render: {error}")))
}

/// `DELETE /v1/network/layers/project?project=`: clear the project
/// layer and re-apply its documented workspaces.
pub(crate) fn project_layer_clear(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    crate::project::validate_shared_project_name(project).map_err(|error| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("invalid 'project': {error:#}"),
        )
    })?;
    let cleared = crate::network::layers::clear_project(state_dir, project).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot clear project layer: {error:#}"),
        )
    })?;
    crate::workspace::reapply_project_documented(state_dir, project);
    Ok(json!({ "cleared": cleared.is_some() }))
}
