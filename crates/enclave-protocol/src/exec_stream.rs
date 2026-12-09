//! Payloads carried by the framed exec stream.
//!
//! The frame codec is transport-only; these types define what a `META`,
//! `CONTROL`, and `EXIT` payload mean so all clients decode the same JSON.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const UPGRADE_PROTOCOL: &str = "enclave-stream/1";
pub const CONTENT_TYPE: &str = "application/x-enclave-frames";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecStreamMeta {
    pub job_id: String,
    pub sandbox_id: String,
    pub workspace_id: String,
    pub operation_id: String,
    #[serde(default)]
    pub pty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecStreamExit {
    pub exit_code: i32,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ExecStreamControl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_stdin: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resize: Option<ExecStreamResize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExecStreamResize {
    pub cols: u16,
    pub rows: u16,
}
