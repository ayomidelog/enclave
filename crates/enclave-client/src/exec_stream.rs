//! A streaming exec connection.
//!
//! The stream is an HTTP upgrade to the frame protocol. The client keeps the
//! socket open, reads frames as they arrive, and may write stdin or control
//! frames while the command is still running.

use std::io::{BufRead, BufReader, Read, Write};

use enclave_protocol::envelope::Envelope;
use enclave_protocol::exec_stream::{ExecStreamControl, ExecStreamResize, UPGRADE_PROTOCOL};
use enclave_protocol::frame::{Frame, FrameType, MAX_FRAME_PAYLOAD};
use enclave_protocol::http::Method;
use enclave_protocol::version::{CLIENT_HEADER, PROTOCOL_HEADER, PROTOCOL_VERSION};
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::Value;

use crate::error::ClientError;
use crate::flow;
use crate::tls::ClientStream;
use crate::Client;

#[derive(Debug, Clone)]
pub struct ExecStreamOptions {
    pub cwd: String,
    pub pty: bool,
    pub rows: u16,
    pub cols: u16,
}

impl Default for ExecStreamOptions {
    fn default() -> Self {
        Self {
            cwd: "/home".to_string(),
            pty: false,
            rows: 24,
            cols: 80,
        }
    }
}

impl Client {
    /// Start a command and return its open frame stream.
    pub fn exec_stream(
        &self,
        sandbox: &str,
        workspace: &str,
        argv: &[String],
        cwd: &str,
    ) -> Result<ExecStream, ClientError> {
        self.exec_stream_with_options(
            sandbox,
            workspace,
            argv,
            ExecStreamOptions {
                cwd: cwd.to_string(),
                ..ExecStreamOptions::default()
            },
        )
    }

    pub fn exec_stream_with_options(
        &self,
        sandbox: &str,
        workspace: &str,
        argv: &[String],
        options: ExecStreamOptions,
    ) -> Result<ExecStream, ClientError> {
        if argv.is_empty() {
            return Err(ClientError::Protocol(
                "streaming exec requires a command".to_string(),
            ));
        }
        let target = format!(
            "/v1/sandboxes/{}/workspaces/{}/exec/stream",
            encode(sandbox),
            encode(workspace)
        );
        let payload = serde_json::to_vec(&serde_json::json!({
            "argv": argv,
            "cwd": options.cwd,
            "pty": options.pty,
            "rows": options.rows,
            "cols": options.cols,
        }))
        .map_err(|error| ClientError::Protocol(format!("invalid request body: {error}")))?;
        let mut stream = self.connect_stream()?;
        let request = format!(
            "{} {} HTTP/1.1\r\nHost: enclave\r\n{}: {}\r\n{}: {}\r\n{}{}\
             Upgrade: {}\r\nConnection: Upgrade\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            Method::Post.as_str(),
            target,
            PROTOCOL_HEADER,
            PROTOCOL_VERSION,
            CLIENT_HEADER,
            self.config.client_name,
            self.project_header(),
            self.authorization_header(),
            UPGRADE_PROTOCOL,
            payload.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|source| ClientError::Io {
                context: "failed to write upgrade request",
                source,
            })?;
        stream
            .write_all(&payload)
            .and_then(|_| stream.flush())
            .map_err(|source| ClientError::Io {
                context: "failed to write upgrade request body",
                source,
            })?;

        let mut reader = BufReader::new(stream);
        let status = read_status(&mut reader)?;
        if status != 101 {
            return Err(read_upgrade_error(&mut reader, status));
        }
        let job_id = read_headers(&mut reader)?
            .into_iter()
            .find_map(|(name, value)| (name == "enclave-job-id").then_some(value))
            .unwrap_or_default();
        let _ = flow::send_initial_window(reader.get_mut());
        Ok(ExecStream { reader, job_id })
    }

    pub(crate) fn connect_stream(&self) -> Result<ClientStream, ClientError> {
        if let Some(tls) = &self.config.tls {
            return crate::tls::connect(tls, self.config.read_timeout, self.config.write_timeout);
        }
        if !self.config.socket_path.exists() {
            return Err(ClientError::SocketMissing(self.config.socket_path.clone()));
        }
        crate::verify_socket(&self.config.socket_path)
            .map_err(|error| ClientError::Protocol(format!("{error:#}")))?;
        let stream = std::os::unix::net::UnixStream::connect(&self.config.socket_path).map_err(
            |source| ClientError::ConnectionFailed {
                socket_path: self.config.socket_path.clone(),
                source,
            },
        )?;
        stream
            .set_write_timeout(Some(self.config.write_timeout))
            .map_err(|source| ClientError::Io {
                context: "failed to set socket write timeout",
                source,
            })?;
        Ok(ClientStream::Unix(stream))
    }
}

pub struct ExecStream {
    reader: BufReader<ClientStream>,
    job_id: String,
}

impl ExecStream {
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    /// Read the next frame, or `None` when the daemon closes the stream.
    ///
    /// A Ping from the daemon is answered with a Ping echo before the frame
    /// is returned: the daemon treats any frame from the client as proof of
    /// life and cancels streams whose client goes silent past its liveness
    /// deadline, so an idle-but-attached stream must keep answering.
    pub fn read_frame(&mut self) -> Result<Option<Frame>, ClientError> {
        let frame = Frame::decode(&mut self.reader)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        if let Some(frame) = &frame {
            if frame.frame_type == FrameType::Ping {
                let _ = self.write_frame(Frame::new(FrameType::Ping, frame.payload.clone()));
            }
            if let Some(bytes) = flow::granted(frame) {
                let _ = flow::send_window(self.reader.get_mut(), bytes);
            }
        }
        Ok(frame)
    }

    pub fn write_stdin(&mut self, data: &[u8]) -> Result<(), ClientError> {
        for chunk in data.chunks(MAX_FRAME_PAYLOAD) {
            self.write_frame(Frame::new(FrameType::Stdin, chunk.to_vec()))?;
        }
        Ok(())
    }

    /// Signal stdin EOF without closing the connection.
    pub fn close_stdin(&mut self) -> Result<(), ClientError> {
        self.write_frame(Frame::new(FrameType::Stdin, Vec::new()))
    }

    pub fn send_control(&mut self, control: &ExecStreamControl) -> Result<(), ClientError> {
        let payload = serde_json::to_vec(control)
            .map_err(|error| ClientError::Protocol(format!("invalid control: {error}")))?;
        self.write_frame(Frame::new(FrameType::Control, payload))
    }

    pub fn cancel(&mut self) -> Result<(), ClientError> {
        self.send_control(&ExecStreamControl {
            cancel: Some(true),
            ..ExecStreamControl::default()
        })
    }

    pub fn signal(&mut self, signal: &str) -> Result<(), ClientError> {
        self.send_control(&ExecStreamControl {
            signal: Some(signal.to_string()),
            ..ExecStreamControl::default()
        })
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), ClientError> {
        self.send_control(&ExecStreamControl {
            resize: Some(ExecStreamResize { cols, rows }),
            ..ExecStreamControl::default()
        })
    }

    fn write_frame(&mut self, frame: Frame) -> Result<(), ClientError> {
        frame
            .encode(self.reader.get_mut())
            .map_err(|source| ClientError::Io {
                context: "failed to write exec frame",
                source,
            })
    }
}

pub(crate) fn read_status(reader: &mut impl BufRead) -> Result<u16, ClientError> {
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|source| ClientError::Io {
            context: "failed to read upgrade response",
            source,
        })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(ClientError::Protocol(format!(
            "invalid HTTP response status line {status_line:?}"
        )));
    }
    parts
        .next()
        .and_then(|raw| raw.parse().ok())
        .ok_or_else(|| ClientError::Protocol("missing HTTP response status".into()))
}

pub(crate) fn read_headers(
    reader: &mut impl BufRead,
) -> Result<Vec<(String, String)>, ClientError> {
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|source| ClientError::Io {
                context: "failed to read upgrade headers",
                source,
            })?;
        if line == "\r\n" || line == "\n" {
            return Ok(headers);
        }
        if line.is_empty() {
            return Err(ClientError::Protocol(
                "upgrade response ended inside headers".into(),
            ));
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
}

pub(crate) fn read_upgrade_error(reader: &mut impl Read, status: u16) -> ClientError {
    let mut body = Vec::new();
    let _ = reader.read_to_end(&mut body);
    match serde_json::from_slice::<Envelope<Value>>(&body) {
        Ok(envelope) => ClientError::Api(envelope.error.unwrap_or_else(|| {
            ApiError::new(
                ErrorCode::Internal,
                format!("daemon returned HTTP status {status}"),
            )
        })),
        Err(error) => {
            ClientError::Protocol(format!("invalid upgrade error (status {status}): {error}"))
        }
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
