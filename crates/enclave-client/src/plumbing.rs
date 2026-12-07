use super::*;

impl Client {
    pub(crate) fn open_raw_stream(&self) -> Result<tls::ClientStream, ClientError> {
        match &self.config.tls {
            Some(tls) => tls::connect(tls, self.config.read_timeout, self.config.write_timeout),
            None => {
                if !self.config.socket_path.exists() {
                    return Err(ClientError::SocketMissing(self.config.socket_path.clone()));
                }
                crate::verify_socket(&self.config.socket_path)
                    .map_err(|error| ClientError::Protocol(format!("{error:#}")))?;
                let stream = UnixStream::connect(&self.config.socket_path).map_err(|source| {
                    ClientError::ConnectionFailed {
                        socket_path: self.config.socket_path.clone(),
                        source,
                    }
                })?;
                stream
                    .set_read_timeout(Some(self.config.read_timeout))
                    .map_err(|source| ClientError::Io {
                        context: "failed to set socket read timeout",
                        source,
                    })?;
                stream
                    .set_write_timeout(Some(self.config.write_timeout))
                    .map_err(|source| ClientError::Io {
                        context: "failed to set socket write timeout",
                        source,
                    })?;
                Ok(tls::ClientStream::Unix(stream))
            }
        }
    }

    pub(crate) fn request_headers(&self) -> Vec<(String, String)> {
        let mut headers = vec![
            (PROTOCOL_HEADER.to_string(), PROTOCOL_VERSION.to_string()),
            (CLIENT_HEADER.to_string(), self.config.client_name.clone()),
        ];
        if let Some(project) = self.config.project.as_deref() {
            headers.push((
                enclave_protocol::version::PROJECT_HEADER.to_string(),
                project.to_string(),
            ));
        }
        if let Some(token) = self.config.token.as_deref() {
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
        headers
    }

    pub(crate) fn send(
        &self,
        method: Method,
        path: &str,
        body: &[u8],
        content_type: &str,
        idempotency_key: Option<&str>,
        operation_id: Option<&str>,
    ) -> Result<RawResponse, ClientError> {
        let mut stream = self.open_raw_stream()?;

        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: enclave\r\n{}: {}\r\n{}: {}\r\nConnection: close\r\n",
            method.as_str(),
            path,
            PROTOCOL_HEADER,
            PROTOCOL_VERSION,
            CLIENT_HEADER,
            self.config.client_name,
        );
        request.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            body.len()
        ));
        if let Some(key) = idempotency_key {
            request.push_str(&format!("{IDEMPOTENCY_HEADER}: {key}\r\n"));
        }
        if let Some(id) = operation_id {
            request.push_str(&format!(
                "{}: {id}\r\n",
                enclave_protocol::version::OPERATION_HEADER
            ));
        }
        if let Some(project) = self.config.project.as_deref() {
            request.push_str(&format!(
                "{}: {project}\r\n",
                enclave_protocol::version::PROJECT_HEADER
            ));
        }
        if let Some(token) = self.config.token.as_deref() {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|source| ClientError::Io {
                context: "failed to write request headers",
                source,
            })?;
        stream.write_all(body).map_err(|source| ClientError::Io {
            context: "failed to write request body",
            source,
        })?;
        stream.flush().map_err(|source| ClientError::Io {
            context: "failed to flush request",
            source,
        })?;
        read_response(stream, self.config.max_response_bytes)
    }
}
