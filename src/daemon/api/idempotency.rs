use std::fs;
use std::path::{Path, PathBuf};

use enclave_protocol::{ApiError, ErrorCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::fsutil;

#[derive(Debug, Serialize, Deserialize)]
struct Record {
    fingerprint: String,
    method: String,
    path: String,
    status: u16,
    body: Value,
}

pub(super) struct Outcome {
    pub status: u16,
    pub body: Value,
    pub replayed: bool,
}

pub(super) fn execute<F>(
    state_dir: &Path,
    uid: u32,
    method: &str,
    path: &str,
    key: &str,
    fingerprint: &str,
    run: F,
) -> Result<Outcome, ApiError>
where
    F: FnOnce() -> Result<(u16, Value), ApiError>,
{
    validate_key(key)?;
    let request_path = path.to_string();
    let file = record_path(state_dir, uid, method, path, key);
    let lock = file.with_extension("lock");
    fsutil::with_file_lock(&lock, || {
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
            if record.fingerprint != fingerprint {
                return Err(anyhow::Error::new(
                    ApiError::new(
                        ErrorCode::IdempotencyConflict,
                        "this idempotency key was already used for a different request",
                    )
                    .with_details(serde_json::json!({
                        "method": record.method,
                        "path": record.path,
                    })),
                ));
            }
            return Ok(Outcome {
                status: record.status,
                body: record.body,
                replayed: true,
            });
        }

        let (status, body) = run()?;
        let record = Record {
            fingerprint: fingerprint.to_string(),
            method: method.to_string(),
            path: request_path,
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
        error.downcast::<ApiError>().unwrap_or_else(|error| {
            ApiError::new(
                ErrorCode::Internal,
                format!("idempotency handling failed: {error:#}"),
            )
        })
    })
}

pub(super) fn fingerprint(method: &str, path: &str, body: &[u8]) -> String {
    let mut digest = Sha256::new();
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

fn record_path(state_dir: &Path, uid: u32, method: &str, path: &str, key: &str) -> PathBuf {
    let mut digest = Sha256::new();
    digest.update(uid.to_be_bytes());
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
