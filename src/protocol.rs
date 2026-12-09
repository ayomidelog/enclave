use serde::Deserialize;
use serde_json::Value;

/// One dispatch call: the action to run and its parameters.
///
/// HTTP handlers build this from the route, query, and body; dispatch runs it.
/// It is the internal call shape, not a wire format.
#[derive(Debug, Deserialize)]
pub struct Request {
    pub action: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub project: Option<String>,
}
