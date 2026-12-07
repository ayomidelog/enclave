use super::*;

/// `GET /v1/network/log`: decision records newest-first.
///
/// Query: `workspace`, `verdict` (allow|deny|would_deny), `name` (exact or
/// `*.suffix`), `since_seq`, `limit`. Reads the in-memory ring; history
/// beyond it lives in the JSONL file the ring spilled.
/// Parse an optional positive query scalar, defaulting when absent.
fn query_usize(
    query: &BTreeMap<String, String>,
    key: &str,
    default: usize,
) -> Result<usize, ApiError> {
    match query.get(key) {
        None => Ok(default),
        Some(raw) => raw.parse::<usize>().map_err(|_| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("'{key}' must be a positive integer"),
            )
        }),
    }
}

/// `GET /v1/network/learn`: aggregate one workspace's observed names
/// (`workspace` required, `sandbox`/`top`/`limit` optional).
pub(crate) fn learn_show(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let workspace = query.get("workspace").ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            "missing 'workspace'".to_string(),
        )
    })?;
    let top = query_usize(query, "top", 20)?;
    let limit = query_usize(query, "limit", 10_000)?;
    Ok(crate::network::learn::show_workspace(
        state_dir,
        query.get("sandbox").map(String::as_str),
        workspace,
        limit,
        top,
    ))
}

/// `GET /v1/network/learn/generate`: candidate names, list text, and
/// allow rules from one workspace's observations (`verdict` any by
/// default; `min_hits`/`top`/`limit`/`granularity`/`merge`/`exclude`
/// optional).
pub(crate) fn learn_generate(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let workspace = query.get("workspace").ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            "missing 'workspace'".to_string(),
        )
    })?;
    let verdict = query.get("verdict").map(String::as_str).unwrap_or("any");
    let verdict = crate::network::learn::GenerateVerdict::parse(verdict).ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("unknown verdict '{verdict}'"),
        )
    })?;
    let granularity = query
        .get("granularity")
        .map(String::as_str)
        .unwrap_or("host");
    let granularity = crate::network::learn::Granularity::parse(granularity).ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("unknown granularity '{granularity}'"),
        )
    })?;
    let min_hits = query_usize(query, "min_hits", 1)? as u64;
    let top = query_usize(query, "top", 100)?;
    let limit = query_usize(query, "limit", 10_000)?;
    let merge = query
        .get("merge")
        .map(|raw| {
            raw.parse::<usize>().map_err(|_| {
                ApiError::new(
                    ErrorCode::InvalidArgument,
                    format!("merge must be an integer (found '{raw}')"),
                )
            })
        })
        .transpose()?;
    let exclude: Vec<String> = query
        .get("exclude")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    crate::network::learn::generate_workspace(
        state_dir,
        &crate::network::learn::GenerateRequest {
            sandbox: query.get("sandbox").map(String::as_str),
            workspace,
            verdict,
            min_hits,
            limit,
            top,
            granularity,
            merge,
            exclude: &exclude,
        },
    )
    .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, error))
}
