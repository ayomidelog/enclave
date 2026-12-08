use enclave_protocol::{ApiError, ErrorCode};
use serde_json::Value;

use super::handlers::Env;

pub(super) fn list(sandbox: &str, env: &Env<'_>) -> Result<Value, ApiError> {
    let links = crate::network::mesh::list_links(&env.config.state_dir, sandbox)
        .map_err(|error| ApiError::new(ErrorCode::SandboxNotFound, format!("{error:#}")))?;
    serde_json::to_value(links).map_err(serde_error)
}

pub(super) fn create(sandbox: &str, body: &Value, env: &Env<'_>) -> Result<Value, ApiError> {
    let from = require_str(body, "from")?;
    let to = require_str(body, "to")?;
    let port = body
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)
        .ok_or_else(|| invalid("port must be 1-65535"))?;
    let protocol = body
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("tcp");
    let links =
        crate::network::mesh::add_link(&env.config.state_dir, sandbox, from, to, port, protocol)
            .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
    serde_json::to_value(links).map_err(serde_error)
}

pub(super) fn delete(
    sandbox: &str,
    request: &enclave_protocol::http::HttpRequest,
    env: &Env<'_>,
) -> Result<Value, ApiError> {
    let from = request
        .query
        .get("from")
        .map(String::as_str)
        .ok_or_else(|| invalid("from is required"))?;
    let to = request
        .query
        .get("to")
        .map(String::as_str)
        .ok_or_else(|| invalid("to is required"))?;
    let port = request
        .query
        .get("port")
        .and_then(|raw| raw.parse::<u16>().ok())
        .filter(|port| *port > 0)
        .ok_or_else(|| invalid("port must be 1-65535"))?;
    let protocol = request
        .query
        .get("protocol")
        .map(String::as_str)
        .unwrap_or("tcp");
    let links =
        crate::network::mesh::remove_link(&env.config.state_dir, sandbox, from, to, port, protocol)
            .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
    serde_json::to_value(links).map_err(serde_error)
}

fn require_str<'a>(body: &'a Value, name: &str) -> Result<&'a str, ApiError> {
    body.get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(&format!("{name} is required")))
}

fn invalid(message: &str) -> ApiError {
    ApiError::new(ErrorCode::InvalidArgument, message.to_string())
}

fn serde_error(error: serde_json::Error) -> ApiError {
    ApiError::new(ErrorCode::Internal, error.to_string())
}
