use super::lists::check_list_name;
use super::*;

/// `GET /v1/network/profiles`: every profile with its list count.
pub(crate) fn profile_catalog(state_dir: &std::path::Path) -> Result<Value, ApiError> {
    let mut profiles = Vec::new();
    for name in crate::network::profiles::list_profiles(state_dir) {
        let Ok(Some(doc)) = crate::network::profiles::read_profile(state_dir, &name) else {
            continue;
        };
        profiles.push(json!({
            "name": name,
            "description": doc.description,
            "lists": doc.lists.len(),
        }));
    }
    Ok(json!({ "profiles": profiles }))
}

/// `GET /v1/network/profiles/{name}`: the profile document.
pub(crate) fn profile_show(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
    check_list_name(name)?;
    let doc = crate::network::profiles::read_profile(state_dir, name)
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("unknown profile '{name}'"),
            )
        })?;
    Ok(json!({
        "name": doc.name,
        "description": doc.description,
        "lists": doc.lists,
    }))
}

/// `PUT /v1/network/profiles/{name}`: create or replace a profile
/// (`{"description": ..., "lists": [{use, action, ...}]}`). Replacing
/// a profile re-resolves its consumers on their next push; moves that
/// must take effect at once re-apply the referencing workspaces here.
pub(crate) fn profile_write(
    state_dir: &std::path::Path,
    name: &str,
    body: &Value,
) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    let description = body
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let lists: Vec<enclave_netpolicy::policy::RawListReference> = body
        .get("lists")
        .map(|lists| serde_json::from_value(lists.clone()))
        .transpose()
        .map_err(|error| invalid(format!("bad 'lists': {error}")))?
        .unwrap_or_default();
    let doc = crate::network::profiles::ProfileDoc {
        name: name.to_string(),
        description,
        lists,
    };
    let unchanged = crate::network::profiles::read_profile(state_dir, name)
        .ok()
        .flatten()
        .is_some_and(|old| old.description == doc.description && old.lists == doc.lists);
    crate::network::profiles::write_profile(state_dir, name, &doc)
        .map_err(|error| invalid(format!("{error:#}")))?;
    // A changed profile changes what its consumers enforce: re-apply
    // them at once rather than waiting for their next push. Identical
    // rewrites skip the churn.
    if !unchanged {
        crate::workspace::reapply_profile_consumers(state_dir, name);
    }
    Ok(json!({
        "name": name,
        "description": doc.description,
        "lists": doc.lists.len(),
    }))
}

/// `DELETE /v1/network/profiles/{name}`: drop a profile. Included
/// profiles refuse with their consumers named.
pub(crate) fn profile_delete(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    crate::network::profiles::delete_profile(state_dir, name)
        .map_err(|error| invalid(format!("{error:#}")))?;
    Ok(json!({ "name": name }))
}
