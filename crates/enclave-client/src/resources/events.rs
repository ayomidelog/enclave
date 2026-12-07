use super::*;

/// A server-sent event stream over one long-lived connection.
pub struct EventStream {
    reader: std::io::BufReader<crate::tls::ClientStream>,
}

impl EventStream {
    pub(crate) fn open(client: &Client, since: Option<u64>) -> Result<Self, ClientError> {
        use std::io::{BufRead, Write};
        let mut stream = client.open_raw_stream()?;
        let mut request = format!(
            "GET /v1/events{} HTTP/1.1\r\nHost: enclave\r\n",
            since
                .map(|cursor| format!("?since={cursor}"))
                .unwrap_or_default()
        );
        for (name, value) in client.request_headers() {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|source| ClientError::Io {
                context: "failed to send events request",
                source,
            })?;
        let mut reader = std::io::BufReader::new(stream);
        let mut status = String::new();
        reader
            .read_line(&mut status)
            .map_err(|source| ClientError::Io {
                context: "failed to read events response",
                source,
            })?;
        if !status.contains(" 200") {
            return Err(ClientError::Protocol(format!(
                "events stream rejected: {}",
                status.trim()
            )));
        }
        loop {
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|source| ClientError::Io {
                    context: "failed to read events headers",
                    source,
                })?;
            if line.trim().is_empty() {
                break;
            }
        }
        Ok(Self { reader })
    }

    /// The next event, or `None` once the stream ends.
    pub fn next_event(&mut self) -> Option<Result<Value, ClientError>> {
        use std::io::BufRead;
        let mut payload = String::new();
        loop {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) => return None,
                Ok(_) => {}
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::TimedOut
                        || error.kind() == std::io::ErrorKind::WouldBlock
                    {
                        continue;
                    }
                    return Some(Err(ClientError::Io {
                        context: "failed to read event stream",
                        source: error,
                    }));
                }
            }
            if line.starts_with(':') || line.trim().is_empty() {
                if line.trim().is_empty() && !payload.is_empty() {
                    return Some(serde_json::from_str(&payload).map_err(|error| {
                        ClientError::Protocol(format!("invalid event payload: {error}"))
                    }));
                }
                continue;
            }
            if let Some(data) = line.strip_prefix("data:") {
                payload.push_str(data.trim_start());
            }
        }
    }
}
