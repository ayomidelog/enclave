//! Network policy endpoints over inline documents: validate and explain.
//!
//! Both take the full policy bundle in the request body. Validate runs
//! the apply pipeline (system merge, profiles, list pins) against the
//! daemon store without writing, so it cannot approve what apply would
//! reject; explain compiles the bare document with default admin flags,
//! answering "what would this document do" through the same
//! [`enclave_netpolicy`] engine the offline CLI uses.

use std::collections::BTreeMap;
use std::net::IpAddr;

use enclave_netpolicy::compiler::{compile, CompileError, RawPolicyBundle};
use enclave_netpolicy::decide::{decide, request_ctx, EmptyLists};
use enclave_netpolicy::policy::AdminFlags;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::network::decision_log;

/// `POST /v1/network/lists`: compile `text` as `format` into a new
/// immutable version of the named list. Returns the version record
/// (version, digest, stats). Malformed requests and unparseable feeds
/// are `INVALID_ARGUMENT`; nothing is stored on failure.
pub(super) fn list_create(state_dir: &std::path::Path, body: &Value) -> Result<Value, ApiError> {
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
        crate::network::lists::set_feed(state_dir, name, config)
            .map_err(|error| invalid(format!("{error:#}")))?;
    }
    Ok(version_response(name, &record))
}

/// Reject path-parameter names that could escape the store
/// directory (routes decode `%2F`, so this runs per handler).
fn check_list_name(name: &str) -> Result<(), ApiError> {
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
pub(super) fn list_catalog(state_dir: &std::path::Path) -> Result<Value, ApiError> {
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
pub(super) fn list_show(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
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
pub(super) fn list_version(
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
pub(super) fn list_entries(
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
pub(super) fn list_channel(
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
pub(super) fn list_delete(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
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
pub(super) fn list_delete_version(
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

/// `GET /v1/network/ca`: the state dir's interception trust bundle
/// (PEM) plus the current root's SHA-256 fingerprint over the DER
/// bytes, so callers can verify out-of-band before trusting. The
/// bundle carries the previous root too during a rotation overlap.
/// Read-only: the daemon ensures the CA at boot, so a missing file
/// is an internal failure, never an implicit creation.
pub(super) fn ca_show(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    let ca_dir = crate::project::project_root(state_dir, project);
    let pem = enclave_ca::trust_bundle(&ca_dir).map_err(|_| {
        ApiError::new(
            ErrorCode::NetworkCaUnavailable,
            format!("no interception CA provisioned for project '{project}'"),
        )
    })?;
    let der = first_pem_cert(&pem)?;
    let digest = Sha256::digest(der.as_ref());
    let mut sha256 = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(sha256, "{byte:02x}").expect("hex push");
    }
    Ok(json!({ "project": project, "certificate_pem": pem, "sha256": sha256 }))
}

/// `GET /v1/network/ca/status`: root details (subject, validity),
/// issuer presence, attached workspaces, and trust coverage notes.
/// Runtimes with private stores report as not covered unless a
/// `trust_adapters` entry applies (none exist yet).
pub(super) fn ca_status(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    let ca_dir = crate::project::project_root(state_dir, project);
    let root_present =
        enclave_ca::ca_cert_path(&ca_dir).is_file() && enclave_ca::ca_key_path(&ca_dir).is_file();
    let mut status = json!({
        "project": project,
        "provisioned": root_present,
        "issuer_present": enclave_ca::issuer_cert_path(&ca_dir).is_file(),
    });
    if root_present {
        let pem = enclave_ca::trust_bundle(&ca_dir).map_err(|_| {
            ApiError::new(
                ErrorCode::NetworkCaUnavailable,
                format!("CA bundle for project '{project}' unreadable"),
            )
        })?;
        let der = first_pem_cert(&pem)?;
        let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref()).map_err(|error| {
            ApiError::new(
                ErrorCode::NetworkCaUnavailable,
                format!("stored CA certificate unreadable: {error}"),
            )
        })?;
        let validity = parsed.validity();
        let not_after = validity.not_after.timestamp();
        let days_left = (not_after - chrono::Utc::now().timestamp()).div_euclid(86_400);
        status["subject"] = json!(parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|name| name.as_str().ok())
            .unwrap_or(""));
        status["not_before"] = json!(validity.not_before.timestamp());
        status["not_after"] = json!(not_after);
        status["days_left"] = json!(days_left);
    }
    let attached: Vec<Value> = crate::network::ca::attached_workspaces(state_dir)
        .into_iter()
        .filter(|(_, _, attached)| attached == project)
        .map(|(sandbox, workspace, _)| json!({ "sandbox": sandbox, "workspace": workspace }))
        .collect();
    status["attached"] = Value::Array(attached);
    status["trust"] = json!({
        "system_store_drop_in": true,
        "env_vars": [
            "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
            "GIT_SSL_CAINFO", "PIP_CERT", "CARGO_HTTP_CAINFO", "AWS_CA_BUNDLE", "DENO_CERT",
        ],
        "not_covered": ["java-keystore", "python-certifi"],
    });
    Ok(status)
}

fn first_pem_cert(pem: &str) -> Result<rustls::pki_types::CertificateDer<'static>, ApiError> {
    let mut cursor = std::io::BufReader::new(pem.as_bytes());
    rustls_pemfile::certs(&mut cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("stored CA certificate unreadable: {error}"),
            )
        })?
        .into_iter()
        .next()
        .ok_or_else(|| {
            ApiError::new(
                ErrorCode::Internal,
                "stored CA certificate unreadable: empty PEM".to_string(),
            )
        })
}

/// `GET /v1/network/stats`: the live forwarder counters from the
/// running `netd`, or `{running: false}` when it is down. Reads never
/// start the supervisor: a missing `netd` is a state, not an error.
pub(super) fn stats() -> Result<Value, ApiError> {
    match crate::network::netd::stats_snapshot() {
        Ok(stats) => {
            let stats = serde_json::to_value(stats).map_err(|error| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("cannot render forwarder stats: {error}"),
                )
            })?;
            Ok(json!({ "running": true, "stats": stats }))
        }
        Err(_) => Ok(json!({ "running": false, "stats": Value::Null })),
    }
}

/// `GET /v1/network/layers/system`: the stored system layer document,
/// or null when none governs.
pub(super) fn system_layer_show(state_dir: &std::path::Path) -> Result<Value, ApiError> {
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
pub(super) fn system_layer_set(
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
pub(super) fn system_layer_clear(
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
pub(super) fn project_layer_show(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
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
pub(super) fn project_layer_set(
    state_dir: &std::path::Path,
    body: &Value,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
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
pub(super) fn project_layer_clear(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let project = query
        .get("project")
        .map(String::as_str)
        .unwrap_or(crate::project::DEFAULT_PROJECT);
    let cleared = crate::network::layers::clear_project(state_dir, project).map_err(|error| {
        ApiError::new(
            ErrorCode::Internal,
            format!("cannot clear project layer: {error:#}"),
        )
    })?;
    crate::workspace::reapply_project_documented(state_dir, project);
    Ok(json!({ "cleared": cleared.is_some() }))
}

/// `GET /v1/network/profiles`: every profile with its list count.
pub(super) fn profile_catalog(state_dir: &std::path::Path) -> Result<Value, ApiError> {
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
pub(super) fn profile_show(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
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
pub(super) fn profile_write(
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
pub(super) fn profile_delete(state_dir: &std::path::Path, name: &str) -> Result<Value, ApiError> {
    let invalid = |message: String| ApiError::new(ErrorCode::InvalidArgument, message);
    check_list_name(name)?;
    crate::network::profiles::delete_profile(state_dir, name)
        .map_err(|error| invalid(format!("{error:#}")))?;
    Ok(json!({ "name": name }))
}

/// `POST /v1/network/lists/refresh`: refresh one feed-backed list
/// (`{"name": ...}`) or every due feed-backed list (empty body).
/// Always succeeds at the HTTP layer with per-list outcomes; feed
/// failures keep last-good and land in the outcome, not the status.
pub(super) fn list_refresh(state_dir: &std::path::Path, body: &Value) -> Result<Value, ApiError> {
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
pub(super) fn feed_catalog(state_dir: &std::path::Path) -> Result<Value, ApiError> {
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

/// `GET /v1/network/presets`: shipped presets with versions, for
/// listing and drift comparison.
pub(super) fn preset_catalog() -> Value {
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
pub(super) fn preset_show(name: &str) -> Result<Value, ApiError> {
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

/// `GET /v1/network/lists/{name}/diff`: entry difference between two
/// versions (`from`, `to`; channels or versions). Sides cap at 1000
/// entries each with truncation flags: diffs key review, not export.
pub(super) fn list_diff(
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

/// `POST /v1/network/validate`: run the apply pipeline through
/// compilation and report the verdict; always succeeds at the HTTP
/// layer. A present-but-broken policy is a report (`valid: false`),
/// not a request error — only a missing or non-object `policy`
/// field is `INVALID_ARGUMENT`.
///
/// The pipeline mirrors apply exactly (system merge, profile
/// expansion, list pinning, compile, list validation), so validate
/// cannot approve what apply would reject. Nothing is written.
pub(super) fn validate(state_dir: &std::path::Path, body: &Value) -> Result<Value, ApiError> {
    let doc = policy_doc(body)?;
    let bundle = match serde_json::from_value::<RawPolicyBundle>(doc.clone()) {
        Err(error) => {
            return Ok(crate::network::policy_doc::invalid_report(
                crate::network::policy_doc::doc_digest(doc),
                "policy_parse",
                format!("policy document does not parse: {error}"),
            ));
        }
        Ok(bundle) => bundle,
    };
    // Global candidates validate against the caller's project; no
    // workspace means no template to pin.
    Ok(crate::network::policy_doc::validate_bundle(
        &bundle,
        state_dir,
        &crate::project::current(),
        None,
    ))
}

/// `POST /v1/network/explain`: evaluate a hypothetical request against an
/// inline policy. Unlike `validate`, an unusable policy is a request error
/// (`NETWORK_POLICY_INVALID`) because there is no decision to report.
pub(super) fn explain(body: &Value) -> Result<Value, ApiError> {
    let doc = policy_doc(body)?;
    let bundle: RawPolicyBundle = serde_json::from_value(doc.clone()).map_err(|error| {
        ApiError::new(
            ErrorCode::NetworkPolicyInvalid,
            format!("policy document does not parse: {error}"),
        )
    })?;
    let compiled = compile(bundle, AdminFlags::default()).map_err(|error| {
        let api = ApiError::new(ErrorCode::NetworkPolicyInvalid, error.to_string());
        match &error {
            CompileError::CeilingExceeded {
                layer,
                rule,
                ceiling,
            } => api.with_details(json!({
                "exceeds_ceiling": {
                    "layer": layer,
                    "rule": rule,
                    "ceiling": ceiling,
                },
            })),
            CompileError::Policy(_) => api,
        }
    })?;
    let target = body.get("target").and_then(Value::as_str).ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            "explain requires a string 'target' (URL, domain, or IP literal)",
        )
    })?;
    let port = body
        .get("port")
        .map(|port| {
            port.as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "explain 'port' must be an integer 0-65535",
                    )
                })
        })
        .transpose()?;
    let ip = body
        .get("ip")
        .map(|ip| {
            ip.as_str()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "explain 'ip' must be an IP literal",
                    )
                })
        })
        .transpose()?;
    let ctx = request_ctx(
        target,
        body.get("method").and_then(Value::as_str),
        port,
        ip,
        body.get("tier").and_then(Value::as_str),
    )
    .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, error.to_string()))?;
    let decision = decide(&compiled.policy, &ctx, &EmptyLists);
    Ok(json!({
        "decision": decision,
        "policy_digest": compiled.report.digest,
    }))
}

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
pub(super) fn learn_show(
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
pub(super) fn learn_generate(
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

pub(super) fn log(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let verdict = query
        .get("verdict")
        .map(String::as_str)
        .map(|raw| {
            decision_log::parse_verdict(raw)
                .map_err(|message| ApiError::new(ErrorCode::InvalidArgument, message))
        })
        .transpose()?;
    let entries = decision_log::read_recent(
        state_dir,
        query.get("sandbox").map(String::as_str),
        query.get("workspace").map(String::as_str),
        verdict,
        query
            .get("since_seq")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0),
        query
            .get("limit")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(100),
    );
    let name = query.get("name").map(String::as_str);
    let entries: Vec<Value> = entries
        .into_iter()
        .filter(|entry| {
            name.is_none_or(|pattern| decision_log::matches_name(entry.name.as_deref(), pattern))
        })
        .map(|entry| serde_json::to_value(entry).unwrap_or(Value::Null))
        .collect();
    Ok(json!({ "entries": entries }))
}

/// `GET /v1/network/summary`: aggregates over the in-memory window.
///
/// Query: `workspace`, `top` (default 20). Rule hit counts are empty until
/// enforcement attributes rules; monitor records carry none.
pub(super) fn summary(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let entries = decision_log::read_recent(
        state_dir,
        query.get("sandbox").map(String::as_str),
        query.get("workspace").map(String::as_str),
        None,
        0,
        usize::MAX,
    );
    let top = query
        .get("top")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(20)
        .clamp(1, 200);
    Ok(decision_log::summarize(&entries, top))
}

/// `GET /v1/network/report`: compliance aggregates over a window as
/// JSON (`since` duration like `7d`, RFC3339, or epoch; `format`
/// json; `sandbox`/`workspace`/`top` narrow). CSV rides the raw path
/// below (`report_csv`).
pub(super) fn report(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Value, ApiError> {
    let (since, entries) = report_window(state_dir, query)?;
    let top = query
        .get("top")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let mut summary = decision_log::summarize(&entries, top);
    summary["window"] = json!({
        "since": since,
        "until": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "records": entries.len(),
    });
    if let Some(workspace) = query.get("workspace") {
        summary["workspace"] = json!(workspace);
    }
    if let Some(sandbox) = query.get("sandbox") {
        summary["sandbox"] = json!(sandbox);
    }
    Ok(summary)
}

/// The CSV twin: `kind,name,count,allowed,denied,bytes_out,bytes_in`
/// rows for names then rules, with a `# window` comment first.
pub(super) fn report_csv(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<Vec<u8>, ApiError> {
    let (since, entries) = report_window(state_dir, query)?;
    let top = query
        .get("top")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(usize::MAX)
        .clamp(1, 10_000);
    let summary = decision_log::summarize(&entries, top);
    let mut out = format!(
        "# window since={since} records={}\nkind,name,count,allowed,denied,bytes_out,bytes_in\n",
        entries.len(),
    );
    for name in summary["top_names"].as_array().cloned().unwrap_or_default() {
        out.push_str(&format!(
            "name,{},{},{},{},{},{}\n",
            csv_cell(name["name"].as_str().unwrap_or("")),
            name["count"].as_u64().unwrap_or(0),
            name["allowed"].as_u64().unwrap_or(0),
            name["denied"].as_u64().unwrap_or(0),
            name["bytes_out"].as_u64().unwrap_or(0),
            name["bytes_in"].as_u64().unwrap_or(0),
        ));
    }
    for rule in summary["rules"].as_array().cloned().unwrap_or_default() {
        out.push_str(&format!(
            "rule,{},{},,,,\n",
            csv_cell(rule["rule_id"].as_str().unwrap_or("")),
            rule["hits"].as_u64().unwrap_or(0),
        ));
    }
    Ok(out.into_bytes())
}

fn csv_cell(value: &str) -> String {
    if value.contains([',', '"', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// Read the report window: records at or after `since` (absent means
/// the whole retained window), newest first as stored.
fn report_window(
    state_dir: &std::path::Path,
    query: &BTreeMap<String, String>,
) -> Result<(String, Vec<enclave_netd::record::DecisionRecord>), ApiError> {
    let since = match query.get("since") {
        None => String::new(),
        Some(raw) => parse_window_since(raw)?.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    let entries = decision_log::read_recent(
        state_dir,
        query.get("sandbox").map(String::as_str),
        query.get("workspace").map(String::as_str),
        None,
        0,
        usize::MAX,
    );
    if since.is_empty() {
        return Ok((since, entries));
    }
    let cutoff = chrono::DateTime::parse_from_rfc3339(&since).map_err(|_| {
        ApiError::new(
            ErrorCode::Internal,
            "report window failed to parse".to_string(),
        )
    })?;
    let kept = entries
        .into_iter()
        .filter(|entry| {
            chrono::DateTime::parse_from_rfc3339(&entry.ts)
                .map(|ts| ts >= cutoff)
                .unwrap_or(false)
        })
        .collect();
    Ok((since, kept))
}

/// Parse a window bound: `7d`/`12h`/`30m`/`90s` durations back from
/// now, an RFC3339 timestamp, or epoch seconds.
fn parse_window_since(raw: &str) -> Result<chrono::DateTime<chrono::Utc>, ApiError> {
    let invalid = || {
        ApiError::new(
            ErrorCode::InvalidArgument,
            format!("bad 'since' value '{raw}'"),
        )
    };
    if let Ok(epoch) = raw.parse::<i64>() {
        return chrono::DateTime::from_timestamp(epoch, 0).ok_or_else(invalid);
    }
    if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Ok(ts.to_utc());
    }
    let (digits, unit) = raw.split_at(raw.len().saturating_sub(1));
    let amount: i64 = digits.parse().map_err(|_| invalid())?;
    let seconds = match unit {
        "s" => amount,
        "m" => amount.checked_mul(60).ok_or_else(invalid)?,
        "h" => amount.checked_mul(3600).ok_or_else(invalid)?,
        "d" => amount.checked_mul(86_400).ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    Ok(chrono::Utc::now() - chrono::Duration::seconds(seconds.max(0)))
}

/// The policy document travels as `body.policy`; a bare bundle (no wrapper)
/// is accepted too, mirroring the workspace network setter.
fn policy_doc(body: &Value) -> Result<&Value, ApiError> {
    let doc = body.get("policy").unwrap_or(body);
    if doc.is_object() {
        Ok(doc)
    } else {
        Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "request must carry a 'policy' object (or be the policy document itself)",
        ))
    }
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/network.rs"]
mod tests;
