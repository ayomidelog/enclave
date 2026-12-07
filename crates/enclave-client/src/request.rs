use super::*;

impl Client {
    /// One request with an explicit method, optional body, and idempotency key.
    pub fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, ClientError> {
        if !path.starts_with('/') {
            return Err(ClientError::Protocol(
                "request path must start with '/'".to_string(),
            ));
        }
        let payload = match body {
            Some(value) => serde_json::to_vec(value)
                .map_err(|error| ClientError::Protocol(format!("invalid request body: {error}")))?,
            None => Vec::new(),
        };
        let response = self.send(
            method,
            path,
            &payload,
            "application/json",
            idempotency_key,
            None,
        )?;
        envelope_data(response)
    }

    /// A request that names its own operation id, so the caller can cancel or
    /// wait on it before the first response arrives. The id must be a UUID;
    /// anything else is ignored by the daemon in favor of a fresh id.
    pub fn request_with_operation(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
        operation_id: &str,
    ) -> Result<Value, ClientError> {
        if !path.starts_with('/') {
            return Err(ClientError::Protocol(
                "request path must start with '/'".to_string(),
            ));
        }
        let payload = match body {
            Some(value) => serde_json::to_vec(value)
                .map_err(|error| ClientError::Protocol(format!("invalid request body: {error}")))?,
            None => Vec::new(),
        };
        let response = self.send(
            method,
            path,
            &payload,
            "application/json",
            idempotency_key,
            Some(operation_id),
        )?;
        envelope_data(response)
    }
}

pub(crate) fn envelope_data(response: RawResponse) -> Result<Value, ClientError> {
    let envelope: Envelope<Value> = serde_json::from_slice(&response.body).map_err(|error| {
        ClientError::Protocol(format!(
            "invalid control response (status {}): {}",
            response.status, error
        ))
    })?;
    note_operation_id(&envelope.operation_id);
    if envelope.schema_version != PROTOCOL_VERSION {
        return Err(ClientError::Protocol(format!(
            "unsupported response schema version {}",
            envelope.schema_version
        )));
    }
    if !envelope.ok {
        return Err(ClientError::Api(envelope.error.unwrap_or_else(|| {
            enclave_protocol::ApiError::new(
                enclave_protocol::ErrorCode::Internal,
                "daemon reported failure without an error body",
            )
        })));
    }
    if !(200..300).contains(&response.status) {
        return Err(ClientError::Protocol(format!(
            "daemon returned success envelope with HTTP status {}",
            response.status
        )));
    }
    Ok(envelope.data.unwrap_or(Value::Null))
}

pub(crate) fn api_error(response: RawResponse) -> ClientError {
    match serde_json::from_slice::<Envelope<Value>>(&response.body) {
        Ok(envelope) => ClientError::Api(envelope.error.unwrap_or_else(|| {
            enclave_protocol::ApiError::new(
                enclave_protocol::ErrorCode::Internal,
                format!("daemon returned HTTP status {}", response.status),
            )
        })),
        Err(error) => ClientError::Protocol(format!(
            "invalid error response (status {}): {error}",
            response.status
        )),
    }
}

pub(crate) fn encode(raw: &str) -> String {
    let mut encoded = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

#[derive(Debug)]
pub(crate) struct RawResponse {
    pub(crate) status: u16,
    _headers: BTreeMap<String, String>,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn read_response(
    stream: impl Read,
    max_bytes: usize,
) -> Result<RawResponse, ClientError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|source| ClientError::Io {
            context: "failed to read response status",
            source,
        })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(ClientError::Protocol(format!(
            "invalid HTTP response status line {status_line:?}"
        )));
    }
    let status = parts
        .next()
        .and_then(|raw| raw.parse::<u16>().ok())
        .ok_or_else(|| ClientError::Protocol("missing HTTP response status".into()))?;

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|source| ClientError::Io {
                context: "failed to read response headers",
                source,
            })?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        if line.is_empty() {
            return Err(ClientError::Protocol(
                "response ended inside headers".into(),
            ));
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|raw| raw.parse::<usize>().ok());
    let mut body = Vec::new();
    match content_length {
        Some(length) => {
            if length > max_bytes {
                return Err(ClientError::Protocol(format!(
                    "daemon response of {length} bytes exceeds the {max_bytes}-byte limit"
                )));
            }
            body.resize(length, 0);
            reader
                .read_exact(&mut body)
                .map_err(|source| ClientError::Io {
                    context: "failed to read response body",
                    source,
                })?;
        }
        None => {
            reader
                .take((max_bytes + 1) as u64)
                .read_to_end(&mut body)
                .map_err(|source| ClientError::Io {
                    context: "failed to read response body",
                    source,
                })?;
            if body.len() > max_bytes {
                return Err(ClientError::Protocol(
                    "daemon response exceeds the response limit".into(),
                ));
            }
        }
    }
    Ok(RawResponse {
        status,
        _headers: headers,
        body,
    })
}
