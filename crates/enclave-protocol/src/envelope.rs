use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ErrorCode;
use crate::version::SCHEMA_VERSION;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Envelope<T> {
    pub schema_version: u32,
    pub ok: bool,
    pub operation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl<T> Envelope<T> {
    pub fn success(operation_id: impl Into<String>, data: T) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ok: true,
            operation_id: operation_id.into(),
            data: Some(data),
            error: None,
        }
    }

    pub fn failure(operation_id: impl Into<String>, error: ApiError) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ok: false,
            operation_id: operation_id.into(),
            data: None,
            error: Some(error),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub details: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.retryable(),
            retry_after_ms: None,
            details: Value::Null,
            hint: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_retry_after_ms(mut self, delay: u64) -> Self {
        self.retry_after_ms = Some(delay);
        self
    }

    pub fn status(&self) -> u16 {
        self.code.http_status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_omits_error_fields() {
        let envelope = Envelope::success("op-1", serde_json::json!({"ok": true}));
        let value = serde_json::to_value(&envelope).expect("serialize");
        assert_eq!(value["schema_version"], 1);
        assert!(value.get("error").is_none());
    }

    #[test]
    fn failure_carries_a_typed_code_and_retryability() {
        let envelope: Envelope<Value> =
            Envelope::failure("op-2", ApiError::new(ErrorCode::QueueFull, "full"));
        let value = serde_json::to_value(&envelope).expect("serialize");
        assert_eq!(value["error"]["code"], "QUEUE_FULL");
        assert_eq!(value["error"]["retryable"], true);
    }
}
