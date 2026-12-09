use super::*;

/// `POST /v1/network/lists`: compile `text` as `format` into a new
/// immutable version of the named list. Returns the version record
/// (version, digest, stats). Malformed requests and unparseable feeds
/// are `INVALID_ARGUMENT`; nothing is stored on failure.
pub(crate) fn list_create(state_dir: &std::path::Path, body: &Value) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing 'name'".to_string()))?;
    if crate::network::lists::is_builtin(name) {
        return Err(invalid(format!(
            "'{name}' is a built-in list and cannot be created or replaced"
        )));
    }
    let format = body
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("plain")
        .parse::<enclave_netpolicy::lists::ListFormat>()
        .map_err(|message| ApiError::new(ErrorCode::InvalidArgument, message))?;
    let text = body
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing 'text'".to_string()))?;
    let strict = body.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let feed: Option<crate::network::lists::FeedConfig> = body
        .get("feed")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|error| invalid(format!("bad 'feed': {error}")))?;
    if let Some(config) = feed.as_ref() {
        crate::network::feeds::validate_feed_config(config)
            .map_err(|error| invalid(format!("{error:#}")))?;
    }
    let record = crate::network::lists::compile_version(state_dir, name, format, text, strict)
        .map_err(|error| invalid(format!("{error:#}")))?;
    if let Some(config) = feed {
        if let Err(error) = crate::network::lists::set_feed(state_dir, name, config) {
            // Nothing is stored on failure: remove the just-compiled
            // version so the list does not appear created.
            let _ = crate::network::lists::delete_version(state_dir, name, &record.version);
            return Err(invalid(format!("{error:#}")));
        }
    }
    Ok(version_response(name, &record))
}

/// Reject path-parameter names that could escape the store
/// directory (routes decode `%2F`, so this runs per handler).
pub(crate) fn check_list_name(name: &str) -> Result<(), ApiError> {
    if crate::network::lists::valid_name(name) {
        return Ok(());
    }
    Err(ApiError::new(
        ErrorCode::InvalidArgument,
        format!("invalid list name '{name}'"),
    ))
}

/// One version record, as creation and update responses render it.
fn version_response(name: &str, record: &crate::network::lists::VersionRecord) -> Value {
    json!({
        "name": name,
        "version": record.version,
        "digest": record.digest,
        "entries": record.entries,
        "categories": record.categories,
        "accepted": record.accepted,
        "duplicates": record.duplicates,
        "rejected": record.rejected,
        "skipped": record.skipped,
        "unsupported_lines": record.unsupported_lines,
        "created_at": record.created_at,
    })
}

/// `GET /v1/network/lists`: every list with its version count, latest
/// stats, channels, and feed URL. Built-ins sort first; names sort
/// within each group.
pub(crate) fn list_catalog(state_dir: &std::path::Path) -> Result<Value, ApiError> {
    let dir = crate::network::lists::lists_dir(state_dir);
    let mut lists = Vec::new();
    let entries = std::fs::read_dir(&dir).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot read list store: {error}"),
        )
    })?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !crate::network::lists::valid_name(&name) {
            continue;
        }
        let Ok(Some(manifest)) = crate::network::lists::read_manifest(state_dir, &name) else {
            continue;
        };
        let latest = manifest
            .versions
            .iter()
            .max_by_key(|(version, _)| version.parse::<u64>().unwrap_or(0));
        lists.push(json!({
            "name": name,
            "builtin": crate::network::lists::is_builtin(&name),
            "versions": manifest.versions.len(),
            "latest": latest.map(|(version, _)| version.clone()),
            "entries": latest.map(|(_, record)| record.entries).unwrap_or(0),
            "channels": manifest.channels,
            "feed": manifest.feed.as_ref().map(|feed| feed.url.clone()),
        }));
    }
    lists.sort_by(|left, right| {
        let builtin = |entry: &Value| entry["builtin"].as_bool().unwrap_or(false);
        builtin(right)
            .cmp(&builtin(left))
            .then(left["name"].as_str().cmp(&right["name"].as_str()))
    });
    Ok(json!({ "lists": lists }))
}

/// `GET /v1/network/lists/{name}`: the manifest (versions, channels,
/// feed config and state) with the latest format.
pub(crate) fn list_show(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
    check_list_name(name)?;
    let manifest = crate::network::lists::read_manifest(state_dir, name)
        .map_err(|error| ApiError::new(ErrorCode::Internal, format!("{error:#}")))?
        .ok_or_else(|| {
            ApiError::new(ErrorCode::InvalidArgument, format!("unknown list '{name}'"))
        })?;
    let mut versions: Vec<&crate::network::lists::VersionRecord> =
        manifest.versions.values().collect();
    versions.sort_by_key(|record| record.version.parse::<u64>().unwrap_or(u64::MAX));
    Ok(json!({
        "name": name,
        "builtin": crate::network::lists::is_builtin(name),
        "format": versions.last().and_then(|record| record.format),
        "versions": versions,
        "channels": manifest.channels,
        "feed": manifest.feed,
        "feed_state": manifest.feed_state,
    }))
}

/// `POST /v1/network/lists/{name}/versions`: compile full `text` as a
/// new version of an existing list. Manual versions never move
/// channels (stage, then move explicitly); built-ins refuse.
pub(crate) fn list_version(
    state_dir: &std::path::Path,
    name: &str,
    body: &Value,
) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    if crate::network::lists::is_builtin(name) {
        return Err(invalid(format!(
            "'{name}' is a built-in list and cannot be edited"
        )));
    }
    let exists = crate::network::lists::read_manifest(state_dir, name)
        .map_err(|error| invalid(format!("{error:#}")))?
        .is_some();
    if !exists {
        return Err(invalid(format!("unknown list '{name}'")));
    }
    let format = body
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("plain")
        .parse::<enclave_netpolicy::lists::ListFormat>()
        .map_err(|message| ApiError::new(ErrorCode::InvalidArgument, message))?;
    let text = body
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing 'text'".to_string()))?;
    let strict = body.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let record = crate::network::lists::compile_version(state_dir, name, format, text, strict)
        .map_err(|error| invalid(format!("{error:#}")))?;
    Ok(version_response(name, &record))
}

/// `POST /v1/network/lists/{name}/entries`: incrementally add/remove
/// lines, compiling the merged source as a new version of the latest
/// format. JSON lists refuse (re-post full text instead); built-ins
/// refuse; empty edits refuse.
pub(crate) fn list_entries(
    state_dir: &std::path::Path,
    name: &str,
    body: &Value,
) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    if crate::network::lists::is_builtin(name) {
        return Err(invalid(format!(
            "'{name}' is a built-in list and cannot be edited"
        )));
    }
    let manifest = crate::network::lists::read_manifest(state_dir, name)
        .map_err(|error| invalid(format!("{error:#}")))?
        .ok_or_else(|| invalid(format!("unknown list '{name}'")))?;
    let latest = manifest
        .versions
        .values()
        .max_by_key(|record| record.version.parse::<u64>().unwrap_or(0))
        .ok_or_else(|| invalid(format!("list '{name}' has no versions")))?;
    let source = crate::network::lists::read_source(state_dir, name, &latest.version)
        .map_err(|error| invalid(format!("{error:#}")))?;
    let format = match latest.format {
        Some(format) => format,
        None if crate::network::lists::sniffed_json(&source) => {
            return Err(invalid(format!(
                "list '{name}' looks like JSON; re-post full text with a format instead"
            )));
        }
        None => {
            return Err(invalid(format!(
                "list '{name}' predates recorded formats; re-post full text with a format once"
            )));
        }
    };
    if format == enclave_netpolicy::lists::ListFormat::Json {
        return Err(invalid(format!(
            "list '{name}' is JSON; re-post full text instead of patching lines"
        )));
    }
    let lines = |key: &str| -> Result<Vec<String>, ApiError> {
        match body.get(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(lines)) => lines
                .iter()
                .map(|line| {
                    line.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| invalid(format!("'{key}' entries must be strings")))
                })
                .collect(),
            Some(_) => Err(invalid(format!("'{key}' must be an array of strings"))),
        }
    };
    let add = lines("add")?;
    let remove = lines("remove")?;
    if add.is_empty() && remove.is_empty() {
        return Err(invalid(
            "nothing to change: 'add' and 'remove' are both empty".to_string(),
        ));
    }
    let merged = crate::network::lists::merge_entries(&source, &add, &remove);
    let strict = body.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let record = crate::network::lists::compile_version(state_dir, name, format, &merged, strict)
        .map_err(|error| invalid(format!("{error:#}")))?;
    let mut response = version_response(name, &record);
    response["added"] = json!(add.len());
    response["removed"] = json!(remove.len());
    Ok(response)
}

/// `POST /v1/network/lists/{name}/channels`: point `channel` at an
/// existing version, re-pushing consuming policies at once so the
/// move takes effect without a manual apply. Built-ins refuse.
pub(crate) fn list_channel(
    state_dir: &std::path::Path,
    name: &str,
    body: &Value,
) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    if crate::network::lists::is_builtin(name) {
        return Err(invalid(format!(
            "'{name}' is a built-in list and cannot be edited"
        )));
    }
    let channel = body
        .get("channel")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing 'channel'".to_string()))?;
    let version = body
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing 'version'".to_string()))?;
    crate::network::lists::set_channel(state_dir, name, channel, version)
        .map_err(|error| invalid(format!("{error:#}")))?;
    crate::network::netd::reapply_list_consumers(state_dir, name, channel);
    Ok(json!({ "name": name, "channel": channel, "version": version }))
}

/// `DELETE /v1/network/lists/{name}`: drop the list with all versions.
/// Referenced lists refuse with their consumers named; built-ins
/// refuse. Dropped versions leave `netd`'s store too.
pub(crate) fn list_delete(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    let versions: Vec<String> = crate::network::lists::read_manifest(state_dir, name)
        .map_err(|error| invalid(format!("{error:#}")))?
        .map(|manifest| manifest.versions.keys().cloned().collect())
        .unwrap_or_default();
    let dropped = crate::network::lists::delete_list(state_dir, name)
        .map_err(|error| invalid(format!("{error:#}")))?;
    crate::network::netd::remove_snapshots(name, &versions);
    Ok(json!({ "name": name, "deleted_versions": dropped }))
}

/// `DELETE /v1/network/lists/{name}/versions/{version}`: drop one
/// version. Channel targets, pinned versions, and last versions
/// refuse; the dropped version leaves `netd`'s store too.
pub(crate) fn list_delete_version(
    state_dir: &std::path::Path,
    name: &str,
    version: &str,
) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    crate::network::lists::delete_version(state_dir, name, version)
        .map_err(|error| invalid(format!("{error:#}")))?;
    crate::network::netd::remove_snapshots(name, &[version.to_string()]);
    Ok(json!({ "name": name, "version": version }))
}

/// `POST /v1/network/lists/refresh`: refresh one feed-backed list
/// (`{"name": ...}`) or every due feed-backed list (empty body).
/// Always succeeds at the HTTP layer with per-list outcomes; feed
/// failures keep last-good and land in the outcome, not the status.
pub(crate) fn list_refresh(state_dir: &std::path::Path, body: &Value) -> Result<Value, ApiError> {
    if let Some(name) = body.get("name").and_then(Value::as_str) {
        let outcome = crate::network::feeds::refresh_one(state_dir, name).map_err(|error| {
            ApiError::new(
                ErrorCode::InvalidArgument,
                format!("cannot refresh '{name}': {error:#}"),
            )
        })?;
        // A moved channel re-pushes its consumers at once; the refresh
        // response only returns after the new pins are live.
        if outcome.version.is_some() {
            if let Ok(Some(manifest)) = crate::network::lists::read_manifest(state_dir, name) {
                if let Some(feed) = manifest.feed.as_ref() {
                    crate::network::netd::reapply_list_consumers(state_dir, name, &feed.channel);
                }
            }
        }
        emit_refresh_outcome(name, &outcome);
        return Ok(json!({
            "name": name,
            "version": outcome.version,
            "entries": outcome.entries,
            "kept_last_good": outcome.kept_last_good,
            "held": outcome.held,
            "error": outcome.error,
        }));
    }
    let outcomes = crate::network::feeds::refresh_due(state_dir, &|name, channel| {
        crate::network::netd::reapply_list_consumers(state_dir, name, channel);
    });
    for (name, outcome) in &outcomes {
        emit_refresh_outcome(name, outcome);
    }
    Ok(json!({
        "refreshed": outcomes
            .iter()
            .map(|(name, outcome)| {
                json!({
                    "name": name,
                    "version": outcome.version,
                    "entries": outcome.entries,
                    "kept_last_good": outcome.kept_last_good,
                    "held": outcome.held,
                    "error": outcome.error,
                })
            })
            .collect::<Vec<_>>(),
    }))
}

/// Publish one refresh outcome: a new version is an update, a guard
/// hold is its own event, any other error is a failure. Unchanged
/// feeds stay silent. No broker, no events.
fn emit_refresh_outcome(name: &str, outcome: &crate::network::feeds::RefreshOutcome) {
    let Some(broker) = crate::network::event_broker() else {
        return;
    };
    if let Some(version) = outcome.version.as_deref() {
        broker.publish(
            enclave_protocol::EventType::NetworkListUpdated,
            None,
            None,
            None,
            serde_json::json!({
                "list": name,
                "version": version,
                "entries": outcome.entries,
            }),
        );
    } else if outcome.held {
        broker.publish(
            enclave_protocol::EventType::NetworkListShrinkHeld,
            None,
            None,
            None,
            serde_json::json!({
                "list": name,
                "reason": outcome.error,
            }),
        );
    } else if let Some(error) = outcome.error.as_deref() {
        broker.publish(
            enclave_protocol::EventType::NetworkListUpdateFailed,
            None,
            None,
            None,
            serde_json::json!({
                "list": name,
                "error": error,
            }),
        );
    }
}

/// `GET /v1/network/feeds`: every feed-backed list with its feed
/// definition and refresh state. Lists without feeds are absent.
pub(crate) fn feed_catalog(state_dir: &std::path::Path) -> Result<Value, ApiError> {
    let dir = crate::network::lists::lists_dir(state_dir);
    let mut feeds = Vec::new();
    let entries = std::fs::read_dir(&dir).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot read list store: {error}"),
        )
    })?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !crate::network::lists::valid_name(&name) {
            continue;
        }
        let Ok(Some(manifest)) = crate::network::lists::read_manifest(state_dir, &name) else {
            continue;
        };
        let Some(feed) = manifest.feed.as_ref() else {
            continue;
        };
        feeds.push(json!({
            "list": name,
            "feed": feed,
            "state": manifest.feed_state,
        }));
    }
    feeds.sort_by(|left: &Value, right: &Value| left["list"].as_str().cmp(&right["list"].as_str()));
    Ok(json!({ "feeds": feeds }))
}

/// `GET /v1/network/lists/{name}/diff`: entry difference between two
/// versions (`from`, `to`; channels or versions). Sides cap at 1000
/// entries each with truncation flags: diffs key review, not export.
pub(crate) fn list_diff(
    state_dir: &std::path::Path,
    name: &str,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    use std::collections::BTreeSet;
    const DIFF_CAP: usize = 1000;
    let from = query.get("from").map(String::as_str).unwrap_or("stable");
    let to = query.get("to").map(String::as_str).unwrap_or("stable");
    let load = |reference: &str| -> Result<BTreeSet<String>, ApiError> {
        let resolved = crate::network::lists::resolve(state_dir, name, reference)
            .map_err(|error| ApiError::new(ErrorCode::NetworkListNotFound, format!("{error:#}")))?;
        let bytes = std::fs::read(&resolved.path).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("cannot read {}: {error}", resolved.path.display()),
            )
        })?;
        let entries = enclave_netpolicy::lists::snapshot::load(&bytes).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("snapshot {reference} unreadable: {error}"),
            )
        })?;
        Ok(entries
            .iter()
            .map(|entry| entry.source_text.clone())
            .collect())
    };
    let old = load(from)?;
    let new = load(to)?;
    let mut added: Vec<&String> = new.difference(&old).collect();
    let mut removed: Vec<&String> = old.difference(&new).collect();
    added.sort();
    removed.sort();
    let added_truncated = added.len() > DIFF_CAP;
    let removed_truncated = removed.len() > DIFF_CAP;
    added.truncate(DIFF_CAP);
    removed.truncate(DIFF_CAP);
    Ok(json!({
        "list": name,
        "from": from,
        "to": to,
        "added": added,
        "added_truncated": added_truncated,
        "removed": removed,
        "removed_truncated": removed_truncated,
    }))
}
