use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use enclave_protocol::{ApiError, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::fsutil;

const RETENTION_SECS: u64 = 24 * 60 * 60;
const PRUNE_INTERVAL_SECS: u64 = 60 * 60;
const JOIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
const JOIN_RETRY_AFTER_MS: u64 = 5_000;
static LAST_PRUNE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    fingerprint: String,
    method: String,
    path: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    created_at: u64,
    status: u16,
    body: Value,
}

pub(super) struct Outcome {
    pub status: u16,
    pub body: Value,
    pub replayed: bool,
}

pub(super) struct Request<'a> {
    pub uid: u32,
    pub project: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub key: &'a str,
    pub fingerprint: &'a str,
}

pub(super) fn execute<F>(
    state_dir: &Path,
    request: &Request<'_>,
    run: F,
) -> Result<Outcome, ApiError>
where
    F: FnOnce() -> Result<(u16, Value), ApiError>,
{
    let uid = request.uid;
    let project = request.project;
    let method = request.method;
    let path = request.path;
    let key = request.key;
    let fingerprint = request.fingerprint;
    validate_key(key)?;
    maybe_prune(state_dir);
    let request_path = path.to_string();
    let file = record_path(state_dir, uid, project, method, path, key);
    let lock = file.with_extension("lock");
    fsutil::with_file_lock_timeout(&lock, JOIN_TIMEOUT, || {
        if file.exists() {
            let raw = fs::read(&file).map_err(|error| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to read idempotency record: {error}"),
                )
            })?;
            let record: Record = serde_json::from_slice(&raw).map_err(|error| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to parse idempotency record: {error}"),
                )
            })?;
            if record.created_at == 0
                || now_secs().saturating_sub(record.created_at) > RETENTION_SECS
            {
                let _ = fs::remove_file(&file);
            } else if record.fingerprint != fingerprint {
                return Err(anyhow::Error::new(
                    ApiError::new(
                        ErrorCode::IdempotencyConflict,
                        "this idempotency key was already used for a different request",
                    )
                    .with_details(serde_json::json!({
                        "method": record.method,
                        "path": record.path,
                        "project": record.project,
                    })),
                ));
            } else {
                return Ok(Outcome {
                    status: record.status,
                    body: record.body,
                    replayed: true,
                });
            }
        }

        let (status, body) = run()?;
        let record = Record {
            fingerprint: fingerprint.to_string(),
            method: method.to_string(),
            path: request_path,
            project: project.to_string(),
            created_at: now_secs(),
            status,
            body: body.clone(),
        };
        let encoded = serde_json::to_vec(&record).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to encode idempotency record: {error}"),
            )
        })?;
        fsutil::write_file_atomic(&file, &encoded, 0o600).map_err(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to persist idempotency record: {error:#}"),
            )
        })?;
        Ok(Outcome {
            status,
            body,
            replayed: false,
        })
    })
    .map_err(|error| {
        if error.downcast_ref::<fsutil::LockTimeout>().is_some() {
            return in_flight(key);
        }
        error.downcast::<ApiError>().unwrap_or_else(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("idempotency handling failed: {error:#}"),
            )
        })
    })
}

fn in_flight(key: &str) -> ApiError {
    ApiError::new(
        ErrorCode::OperationInProgress,
        "the first request with this idempotency key is still running; retry the same key",
    )
    .with_details(serde_json::json!({ "idempotency_key": key }))
    .with_retry_after_ms(JOIN_RETRY_AFTER_MS)
}

pub(super) fn fingerprint(project: &str, method: &str, path: &str, body: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(project.as_bytes());
    digest.update(b"\0");
    digest.update(method.as_bytes());
    digest.update(b"\0");
    digest.update(path.as_bytes());
    digest.update(b"\0");
    digest.update(body);
    format!("{:x}", digest.finalize())
}

fn validate_key(key: &str) -> Result<(), ApiError> {
    if key.is_empty() || key.len() > 128 {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "Idempotency-Key must be between 1 and 128 characters",
        ));
    }
    if !key
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "Idempotency-Key may only contain letters, digits, '-', '_', '.', and ':'",
        ));
    }
    Ok(())
}

fn record_path(
    state_dir: &Path,
    uid: u32,
    project: &str,
    method: &str,
    path: &str,
    key: &str,
) -> PathBuf {
    let mut digest = Sha256::new();
    digest.update(uid.to_be_bytes());
    digest.update(b"\0");
    digest.update(project.as_bytes());
    digest.update(b"\0");
    digest.update(method.as_bytes());
    digest.update(b"\0");
    digest.update(path.as_bytes());
    digest.update(b"\0");
    digest.update(key.as_bytes());
    state_dir
        .join("idempotency")
        .join(format!("{:x}.json", digest.finalize()))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn maybe_prune(state_dir: &Path) {
    let now = now_secs();
    let last = LAST_PRUNE.load(Ordering::Relaxed);
    if now.saturating_sub(last) < PRUNE_INTERVAL_SECS {
        return;
    }
    if LAST_PRUNE
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        let _ = prune_expired(state_dir);
    }
}

pub(super) fn prune_expired(state_dir: &Path) -> Result<usize, std::io::Error> {
    let root = state_dir.join("idempotency");
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let now = now_secs();
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let expired = if path.extension().and_then(|value| value.to_str()) == Some("json") {
            fs::read(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok())
                .is_none_or(|record| {
                    record.created_at == 0 || now.saturating_sub(record.created_at) > RETENTION_SECS
                })
        } else if path.extension().and_then(|value| value.to_str()) == Some("lock") {
            entry
                .metadata()
                .ok()
                .and_then(|metadata| metadata.modified().ok())
                .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
                .is_some_and(|modified| now.saturating_sub(modified.as_secs()) > RETENTION_SECS)
        } else {
            false
        };
        if expired && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/idempotency.rs"]
mod tests;
