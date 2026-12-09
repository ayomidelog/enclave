//! Scenario loading and route matching.

use serde::{Deserialize, Serialize};

/// One scripted frame on an upgrade route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptFrame {
    /// Frame type name: meta, stdout, stderr, event, exit, error, control.
    #[serde(rename = "type")]
    pub frame_type: String,
    /// Base64 payload. Empty when omitted.
    #[serde(default)]
    pub payload_b64: String,
}

/// Faults a route can inject.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Faults {
    /// Delay before the response headers, in milliseconds.
    #[serde(default)]
    pub latency_ms: u64,
    /// Close the connection without answering.
    #[serde(default)]
    pub close_without_response: bool,
    /// Stop the response body after this many bytes.
    #[serde(default)]
    pub reset_after_bytes: Option<usize>,
    /// Milliseconds between scripted frames.
    #[serde(default)]
    pub frame_gap_ms: u64,
    /// Re-emit the last scripted frame once more.
    #[serde(default)]
    pub duplicate_last_frame: bool,
    /// Cut the final frame's bytes at this length.
    #[serde(default)]
    pub truncate_frame_bytes: Option<usize>,
}

/// One scripted route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route {
    pub method: String,
    /// Exact path match. One of path or path_prefix is required.
    #[serde(default)]
    pub path: Option<String>,
    /// Prefix path match.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// HTTP status for envelope replies.
    #[serde(default = "default_status")]
    pub status: u16,
    /// Envelope `data` for successful replies.
    #[serde(default)]
    pub body: serde_json::Value,
    /// Scripted frames; present means a 101 upgrade instead of an envelope.
    #[serde(default)]
    pub frames: Option<Vec<ScriptFrame>>,
    /// Server-sent event lines; each is emitted as `data: <line>` + blank.
    #[serde(default)]
    pub sse_lines: Option<Vec<String>>,
    /// Error envelope instead of success: {code, message}.
    #[serde(default)]
    pub error: Option<ErrorBody>,
    #[serde(default)]
    pub faults: Faults,
}

fn default_status() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    #[serde(default)]
    pub message: String,
}

/// The whole scripted daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scenario {
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Status when no route matches.
    #[serde(default = "default_status")]
    pub default_status: u16,
    /// Exit the process after this many requests.
    #[serde(default)]
    pub exit_after_requests: Option<u64>,
}

impl Scenario {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn route_for(&self, method: &str, path: &str) -> Option<&Route> {
        self.routes.iter().find(|route| {
            if !route.method.eq_ignore_ascii_case(method) {
                return false;
            }
            if let Some(exact) = route.path.as_deref() {
                return exact == path;
            }
            route
                .path_prefix
                .as_deref()
                .is_some_and(|prefix| path.starts_with(prefix))
        })
    }
}
