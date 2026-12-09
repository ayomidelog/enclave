use super::*;

/// `GET /v1/network/presets`: shipped presets with versions, for
/// listing and drift comparison.
pub(crate) fn preset_catalog() -> Value {
    json!({
        "presets": enclave_netpolicy::preset::PRESETS
            .iter()
            .map(|preset| json!({
                "name": preset.name,
                "version": preset.version,
                "description": preset.description,
            }))
            .collect::<Vec<_>>(),
    })
}

/// `GET /v1/network/presets/{name}`: one preset with its bundle.
pub(crate) fn preset_show(name: &str) -> Result<Value, ApiError> {
    let preset = enclave_netpolicy::preset::preset(name).ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("unknown preset '{name}'"),
        )
    })?;
    Ok(json!({
        "name": preset.name,
        "version": preset.version,
        "description": preset.description,
        "policy": (preset.bundle)(),
    }))
}
