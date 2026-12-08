use super::*;

/// A malformed request.
///
/// Everything this module rejects is a parameter the caller got wrong, so the
/// category is attached here rather than at each of the many call sites. The
/// client then sees `invalid_request` instead of having to match on the wording.
fn invalid(message: impl Into<String>) -> anyhow::Error {
    crate::error::coded(crate::error::ErrorCode::InvalidRequest, message)
}

pub(super) fn require_param_str<'a>(params: &'a Value, keys: &[&str]) -> Result<&'a str> {
    for key in keys {
        if let Some(value) = params.get(key).and_then(Value::as_str) {
            return Ok(value);
        }
    }
    Err(invalid(format!("missing '{}'", keys[0])))
}

pub(super) fn parse_string_array(params: &Value, key: &str) -> Result<Vec<String>> {
    let values = params
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(format!("missing '{}' array", key)))?;

    let mut out = Vec::with_capacity(values.len());
    for (idx, value) in values.iter().enumerate() {
        let item = value
            .as_str()
            .ok_or_else(|| invalid(format!("'{}[{}]' must be a string", key, idx)))?;
        out.push(item.to_string());
    }

    Ok(out)
}

pub(super) fn parse_optional_u64_field(params: &Value, key: &str) -> Result<Option<Option<u64>>> {
    let Some(value) = params.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(Some(None));
    }
    let parsed = value
        .as_u64()
        .ok_or_else(|| invalid(format!("'{}' must be an unsigned integer", key)))?;
    Ok(Some(Some(parsed)))
}

pub(super) fn parse_optional_f64_field(params: &Value, key: &str) -> Result<Option<Option<f64>>> {
    let Some(value) = params.get(key) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(Some(None));
    }
    let parsed = value
        .as_f64()
        .ok_or_else(|| invalid(format!("'{}' must be a number", key)))?;
    Ok(Some(Some(parsed)))
}

pub(in crate::daemon) fn parse_workspace_limits_create(
    params: &Value,
) -> Result<workspace::WorkspaceLimits> {
    // Strict like the update path: a wrong-typed value (string, float,
    // negative) must error, not silently become an absent/unlimited limit.
    let cpu_seconds = parse_optional_u64_field(params, "cpu_seconds")?.flatten();
    let cpu_percent = parse_optional_f64_field(params, "cpu_percent")?.flatten();
    let memory_mb = parse_optional_u64_field(params, "memory_mb")?.flatten();
    let max_procs = parse_optional_u64_field(params, "max_procs")?.flatten();
    let max_open_files = parse_optional_u64_field(params, "max_open_files")?.flatten();
    let disk_mb = parse_optional_u64_field(params, "disk_mb")?.flatten();
    let memory_bytes = checked_megabytes(memory_mb, "memory_mb")?;
    let disk_bytes = checked_megabytes(disk_mb, "disk_mb")?;
    let limits = workspace::WorkspaceLimits {
        cpu_seconds,
        cpu_percent,
        memory_bytes,
        max_processes: max_procs,
        max_open_files,
        disk_bytes,
    };
    limits
        .validate()
        .map_err(|error| invalid(format!("{error:#}")))?;
    Ok(limits)
}

/// A disk allocation the caller asked for, when they asked for one.
///
/// Absent is different from zero: a resize that only changes memory omits the disk
/// field entirely, and the workspace keeps the image it has.
pub(in crate::daemon) fn parse_optional_disk_bytes(params: &Value) -> Result<Option<u64>> {
    // The nested option is flattened: for a resize the interesting distinction is
    // "a value was given" against "the field was omitted", not the update path's
    // "clear it" against "leave it".
    parse_optional_u64_field(params, "disk_mb")?
        .flatten()
        .map(|value| {
            value
                .checked_mul(1024 * 1024)
                .ok_or_else(|| invalid("'disk_mb' is too large"))
        })
        .transpose()
}

/// A memory limit the caller asked for, when they asked for one.
///
/// The value is nested because memory can be cleared: `None` inside `Some` means the
/// caller asked for no limit, and the outer `None` means they did not mention memory.
pub(in crate::daemon) fn parse_optional_memory_bytes(
    params: &Value,
) -> Result<Option<Option<u64>>> {
    let memory_bytes =
        checked_optional_megabytes(parse_optional_u64_field(params, "memory_mb")?, "memory_mb")?;
    if let Some(Some(bytes)) = memory_bytes {
        crate::resource_limits::validate_memory_bytes(Some(bytes))?;
    }
    Ok(memory_bytes)
}

pub(in crate::daemon) fn parse_workspace_limits_update(
    params: &Value,
) -> Result<workspace::WorkspaceLimitsUpdate> {
    let memory_bytes =
        checked_optional_megabytes(parse_optional_u64_field(params, "memory_mb")?, "memory_mb")?;
    let disk_bytes =
        checked_optional_megabytes(parse_optional_u64_field(params, "disk_mb")?, "disk_mb")?;
    Ok(workspace::WorkspaceLimitsUpdate {
        clear_tmp_on_restart: parse_optional_bool_field(params, "clear_tmp_on_restart")?,
        keep_running: parse_optional_bool_field(params, "keep_running")?,
        idle_stop_after_secs: parse_optional_u64_field(params, "idle_stop_after_secs")?,
        destroy_after_secs: parse_optional_u64_field(params, "destroy_after_secs")?,
        cpu_seconds: parse_optional_u64_field(params, "cpu_seconds")?,
        cpu_percent: parse_optional_f64_field(params, "cpu_percent")?,
        memory_bytes,
        max_processes: parse_optional_u64_field(params, "max_procs")?,
        max_open_files: parse_optional_u64_field(params, "max_open_files")?,
        disk_bytes,
    })
}

pub(super) fn checked_megabytes(value: Option<u64>, key: &str) -> Result<Option<u64>> {
    value
        .map(|value| {
            value
                .checked_mul(1024 * 1024)
                .ok_or_else(|| invalid(format!("'{key}' is too large")))
        })
        .transpose()
}

pub(super) fn checked_optional_megabytes(
    value: Option<Option<u64>>,
    key: &str,
) -> Result<Option<Option<u64>>> {
    value.map(|value| checked_megabytes(value, key)).transpose()
}

pub(super) fn parse_optional_bool_field(params: &Value, key: &str) -> Result<Option<Option<bool>>> {
    match params.get(key) {
        None => Ok(None),
        Some(value) if value.is_null() => Ok(Some(None)),
        Some(value) => value
            .as_bool()
            .map(|parsed| Some(Some(parsed)))
            .ok_or_else(|| invalid(format!("'{key}' must be a boolean"))),
    }
}

/// How much cleanup a destructive request requires before it reports success.
///
/// `force` selects force mode, which removes the registry record even when host
/// resources could not be released. An absent or `false` value keeps normal
/// mode, where a retained resource fails the request.
pub(super) fn parse_cleanup_mode(params: &Value) -> Result<workspace::CleanupMode> {
    match parse_optional_bool_field(params, "force")? {
        Some(Some(true)) => Ok(workspace::CleanupMode::Force),
        _ => Ok(workspace::CleanupMode::Normal),
    }
}

pub(super) fn parse_sandbox_limits_create(params: &Value) -> Result<sandbox::SandboxLimits> {
    // Strict like the update path (see parse_workspace_limits_create).
    let limits = sandbox::SandboxLimits {
        cpu_percent: parse_optional_f64_field(params, "cpu_percent")?.flatten(),
        // Checked rather than saturated, so a value that cannot be represented is
        // refused. Saturating would turn an absurd request into a limit of 16 EiB,
        // which is a number nobody asked for and no operator can act on.
        memory_bytes: checked_megabytes(
            parse_optional_u64_field(params, "memory_mb")?.flatten(),
            "memory_mb",
        )?,
        max_processes: parse_optional_u64_field(params, "max_procs")?.flatten(),
        disk_bytes: checked_megabytes(
            parse_optional_u64_field(params, "disk_mb")?.flatten(),
            "disk_mb",
        )?,
        max_running_workspaces: parse_optional_u64_field(params, "max_running_workspaces")?
            .flatten()
            .map(|value| {
                usize::try_from(value).map_err(|_| invalid("'max_running_workspaces' is too large"))
            })
            .transpose()?,
    };
    limits.validate()?;
    if limits.max_running_workspaces == Some(0) {
        return Err(invalid("max_running_workspaces must be greater than 0"));
    }
    Ok(limits)
}

pub(super) fn parse_sandbox_limits_update(params: &Value) -> Result<sandbox::SandboxLimitsUpdate> {
    Ok(sandbox::SandboxLimitsUpdate {
        cpu_percent: parse_optional_f64_field(params, "cpu_percent")?,
        memory_bytes: checked_optional_megabytes(
            parse_optional_u64_field(params, "memory_mb")?,
            "memory_mb",
        )?,
        max_processes: parse_optional_u64_field(params, "max_procs")?,
        disk_bytes: checked_optional_megabytes(
            parse_optional_u64_field(params, "disk_mb")?,
            "disk_mb",
        )?,
        max_running_workspaces: parse_optional_u64_field(params, "max_running_workspaces")?
            .map(|value| value.map(|value| usize::try_from(value).unwrap_or(usize::MAX))),
    })
}
