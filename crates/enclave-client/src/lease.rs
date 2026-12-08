//! A lease whose lifetime is the connection that acquired it.

use std::io::{BufReader, Read, Write};

use enclave_protocol::envelope::Envelope;
use enclave_protocol::http::Method;
use enclave_protocol::version::{CLIENT_HEADER, PROTOCOL_HEADER, PROTOCOL_VERSION};
use serde_json::Value;

use crate::error::ClientError;
use crate::exec_stream::{encode, read_headers, read_status};
use crate::tls::ClientStream;
use crate::Client;

pub struct BoundLease {
    lease_id: String,
    client: Client,
    _socket: ClientStream,
}

impl BoundLease {
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Release explicitly, applying `on_release`, then close the binding.
    pub fn release(self) -> Result<Value, ClientError> {
        let socket = self._socket;
        let key = crate::new_idempotency_key();
        let result = self.client.request(
            Method::Delete,
            &format!("/v1/leases/{}", encode(&self.lease_id)),
            None,
            Some(key.as_str()),
        );
        socket.shutdown();
        result
    }
}

impl Client {
    pub fn acquire_bound_lease(
        &self,
        target: &Value,
        holder: &str,
        ttl_ms: u64,
        on_release: &Value,
    ) -> Result<BoundLease, ClientError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "target": target,
            "holder": holder,
            "ttl_ms": ttl_ms,
            "on_release": on_release,
            "bind": true,
        }))
        .map_err(|error| ClientError::Protocol(format!("invalid lease request: {error}")))?;
        let mut socket = self.connect_stream()?;
        let request = format!(
            "{} /v1/leases HTTP/1.1\r\nHost: enclave\r\n{}: {}\r\n{}: {}\r\n{}{}\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            Method::Post.as_str(),
            PROTOCOL_HEADER,
            PROTOCOL_VERSION,
            CLIENT_HEADER,
            self.config.client_name,
            self.project_header(),
            self.authorization_header(),
            body.len()
        );
        socket
            .write_all(request.as_bytes())
            .and_then(|_| socket.write_all(&body))
            .and_then(|_| socket.flush())
            .map_err(|source| ClientError::Io {
                context: "failed to acquire a connection-bound lease",
                source,
            })?;
        let mut reader = BufReader::new(socket);
        let status = read_status(&mut reader)?;
        let headers = read_headers(&mut reader)?;
        let length = headers
            .iter()
            .find_map(|(name, value)| (name == "content-length").then_some(value))
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        let mut payload = vec![0; length];
        reader
            .read_exact(&mut payload)
            .map_err(|source| ClientError::Io {
                context: "failed to read the lease response",
                source,
            })?;
        let envelope: Envelope<Value> = serde_json::from_slice(&payload).map_err(|error| {
            ClientError::Protocol(format!("invalid lease response (status {status}): {error}"))
        })?;
        if !envelope.ok {
            return Err(ClientError::Api(envelope.error.unwrap_or_else(|| {
                enclave_protocol::ApiError::new(
                    enclave_protocol::ErrorCode::Internal,
                    "daemon reported lease failure without an error body",
                )
            })));
        }
        if !(200..300).contains(&status) {
            return Err(ClientError::Protocol(format!(
                "daemon returned success with HTTP status {status}"
            )));
        }
        let lease_id = envelope
            .data
            .as_ref()
            .and_then(|data| data.get("lease_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::Protocol("lease response has no lease_id".into()))?
            .to_string();
        let socket = reader.into_inner();
        Ok(BoundLease {
            lease_id,
            client: self.clone(),
            _socket: socket,
        })
    }
}
