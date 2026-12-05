//! Stateless network policy endpoints: validate and explain an inline document.
//!
//! N0 has no stored policies, so both endpoints take the full policy bundle
//! in the request body and never touch daemon state. They compile with
//! default admin flags and no lists, answering "what would this document
//! do" — the same question the offline CLI answers, through the same
//! [`enclave_netpolicy`] engine, so online and offline can never disagree.

use std::collections::BTreeMap;
use std::net::IpAddr;

use enclave_netpolicy::compiler::{compile, CompileError, Diagnostic, RawPolicyBundle, Severity};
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
    Ok(json!({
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
    }))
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
        return Ok(json!({
            "name": name,
            "version": outcome.version,
            "entries": outcome.entries,
            "kept_last_good": outcome.kept_last_good,
            "error": outcome.error,
        }));
    }
    let outcomes = crate::network::feeds::refresh_due(state_dir, &|name, channel| {
        crate::network::netd::reapply_list_consumers(state_dir, name, channel);
    });
    Ok(json!({
        "refreshed": outcomes
            .iter()
            .map(|(name, outcome)| {
                json!({
                    "name": name,
                    "version": outcome.version,
                    "entries": outcome.entries,
                    "kept_last_good": outcome.kept_last_good,
                    "error": outcome.error,
                })
            })
            .collect::<Vec<_>>(),
    }))
}

/// `POST /v1/network/validate`: compile only; always succeeds at the HTTP
/// layer. A present-but-broken policy is a report (`valid: false`), not a
/// request error — only a missing or non-object `policy` field is
/// `INVALID_ARGUMENT`.
pub(super) fn validate(body: &Value) -> Result<Value, ApiError> {
    let doc = policy_doc(body)?;
    match serde_json::from_value::<RawPolicyBundle>(doc.clone()) {
        Err(error) => Ok(invalid_report(
            doc_digest(doc),
            "policy_parse",
            format!("policy document does not parse: {error}"),
        )),
        Ok(bundle) => match compile(bundle, AdminFlags::default()) {
            Ok(compiled) => Ok(json!({
                "valid": true,
                "policy_digest": compiled.report.digest,
                "diagnostics": compiled.report.diagnostics,
                "report": compiled.report,
            })),
            Err(error) => Ok(invalid_report(
                doc_digest(doc),
                "policy_invalid",
                error.to_string(),
            )),
        },
    }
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
/// enforcement attributes rules (N1); monitor records carry none.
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

fn invalid_report(digest: String, code: &str, message: String) -> Value {
    json!({
        "valid": false,
        "policy_digest": digest,
        "diagnostics": [Diagnostic {
            severity: Severity::Error,
            code: code.to_string(),
            message,
            rule: None,
        }],
        "report": null,
    })
}

/// Digest of the supplied document. On the success path the compiler's own
/// digest (over the parsed bundle, as the CLI reports) is authoritative;
/// this covers documents that never parsed that far.
fn doc_digest(doc: &Value) -> String {
    let json = serde_json::to_string(doc).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(json.as_bytes());
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/network.rs"]
mod tests;
