use super::*;

/// Run the action, retrying retryable failures with the hinted delay.
/// Only API errors flagged `retryable` are retried, matching the other SDKs.
/// For mutating calls, put a stable `idempotency_key` in the spec or options
/// so retries of the same logical call deduplicate instead of duplicating.
pub fn with_retry<T>(
    mut action: impl FnMut() -> Result<T, ClientError>,
    attempts: u32,
) -> Result<T, ClientError> {
    if attempts == 0 {
        return Err(ClientError::Protocol(
            "with_retry requires at least one attempt".to_string(),
        ));
    }
    let mut last: Option<ClientError> = None;
    for attempt in 0..attempts {
        match action() {
            Ok(value) => return Ok(value),
            Err(error) => {
                let retryable = matches!(&error, ClientError::Api(api) if api.retryable);
                let delay = match &error {
                    ClientError::Api(api) => api.retry_after_ms,
                    _ => None,
                }
                .unwrap_or_else(|| backoff_ms(attempt));
                last = Some(error);
                if !retryable || attempt + 1 >= attempts {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(delay));
            }
        }
    }
    Err(last.expect("retry loop always runs once"))
}

pub(crate) fn backoff_ms(attempt: u32) -> u64 {
    100u64.saturating_mul(1u64 << attempt.min(10)).min(30_000)
}
