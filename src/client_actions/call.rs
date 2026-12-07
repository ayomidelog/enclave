use super::*;

impl HttpCall {
    pub(crate) fn with_body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }
}

pub(crate) fn get(path: &str, query: Option<String>) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Get,
        path: join_query(path, query),
        body: None,
    }
}

pub(crate) fn post(path: &str, body: Value) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Post,
        path: path.to_string(),
        body: Some(body),
    }
}

pub(crate) fn put(path: &str, body: Value) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Put,
        path: path.to_string(),
        body: Some(body),
    }
}

pub(crate) fn delete(path: &str) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Delete,
        path: path.to_string(),
        body: None,
    }
}

pub(crate) fn delete_with(path: &str, query: Option<String>) -> HttpCall {
    HttpCall {
        method: enclave_protocol::http::Method::Delete,
        path: join_query(path, query),
        body: None,
    }
}

pub(crate) fn action_post(params: &Value, word: &str) -> Result<HttpCall> {
    Ok(post(
        &format!("/v1/sandboxes/{}/{}", segment(&sandbox_of(params)?), word),
        params.clone(),
    ))
}

pub(crate) fn join_query(path: &str, query: Option<String>) -> String {
    match query {
        Some(query) if !query.is_empty() => format!("{path}?{query}"),
        _ => path.to_string(),
    }
}

/// The caller's sandbox under any of the legacy param names, when present.
pub(crate) fn optional_sandbox(params: &Value) -> Option<String> {
    params
        .get("sandbox")
        .or_else(|| params.get("sandbox_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The caller's sandbox under any of the legacy param names.
pub(crate) fn sandbox_of(params: &Value) -> Result<String> {
    params
        .get("sandbox")
        .or_else(|| params.get("sandbox_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("daemon action requires 'sandbox'"))
}

/// The caller's workspace under any of the legacy param names.
pub(crate) fn workspace_of(params: &Value) -> Result<String> {
    params
        .get("workspace")
        .or_else(|| params.get("workspace_id"))
        .or_else(|| params.get("name"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("daemon action requires 'workspace'"))
}

pub(crate) fn required(params: &Value, name: &str) -> Result<String> {
    params
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .with_context(|| format!("daemon action requires '{name}'"))
}

/// A query string from the params that are present and scalar.
pub(crate) fn query(params: &Value, names: &[&str]) -> Option<String> {
    let pairs: Vec<String> = names
        .iter()
        .filter_map(|name| {
            let value = match params.get(*name)? {
                Value::String(text) => text.clone(),
                Value::Number(number) => number.to_string(),
                Value::Bool(flag) => flag.to_string(),
                _ => return None,
            };
            Some(format!("{name}={}", segment(&value)))
        })
        .collect();
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("&"))
    }
}

/// Diff endpoints name their snapshots `a` and `b`; actions say from/to.
pub(crate) fn diff_query(params: &Value) -> Result<Option<String>> {
    let from = required(params, "from")?;
    let to = required(params, "to")?;
    Ok(Some(format!("a={}&b={}", segment(&from), segment(&to))))
}

/// Percent-encode one path segment or query value.
pub(crate) fn segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}
