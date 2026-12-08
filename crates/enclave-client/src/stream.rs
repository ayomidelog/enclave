//! One-way framed streams for files, logs, and stats.

use std::io::{BufReader, Write};

use enclave_protocol::exec_stream::UPGRADE_PROTOCOL;
use enclave_protocol::frame::{Frame, FrameType};
use enclave_protocol::http::Method;
use enclave_protocol::version::{CLIENT_HEADER, PROTOCOL_HEADER, PROTOCOL_VERSION};

use crate::error::ClientError;
use crate::exec_stream::{encode, read_headers, read_status, read_upgrade_error};
use crate::flow;
use crate::tls::ClientStream;
use crate::Client;

pub struct FrameStream {
    reader: BufReader<ClientStream>,
    operation_id: String,
}

impl FrameStream {
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    pub fn read_frame(&mut self) -> Result<Option<Frame>, ClientError> {
        let frame = Frame::decode(&mut self.reader)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        if let Some(frame) = &frame {
            if let Some(bytes) = flow::granted(frame) {
                let _ = flow::send_window(self.reader.get_mut(), bytes);
            }
        }
        Ok(frame)
    }

    pub fn cancel(&mut self) -> Result<(), ClientError> {
        Frame::new(FrameType::Control, br#"{"cancel":true}"#.to_vec())
            .encode(self.reader.get_mut())
            .map_err(|source| ClientError::Io {
                context: "failed to cancel the framed stream",
                source,
            })
    }

    pub fn ping(&mut self, payload: &[u8]) -> Result<(), ClientError> {
        Frame::new(FrameType::Ping, payload.to_vec())
            .encode(self.reader.get_mut())
            .map_err(|source| ClientError::Io {
                context: "failed to ping the framed stream",
                source,
            })
    }
}

impl Client {
    pub fn stream_file(
        &self,
        sandbox: &str,
        workspace: &str,
        path: &str,
        follow: bool,
        offset: u64,
    ) -> Result<FrameStream, ClientError> {
        let base = workspace_path(sandbox, workspace);
        self.open_stream(&format!(
            "{base}/files/stream?path={}&follow={follow}&offset={offset}",
            encode(path)
        ))
    }

    pub fn stream_logs(
        &self,
        sandbox: &str,
        workspace: &str,
        follow: bool,
        tail: Option<usize>,
    ) -> Result<FrameStream, ClientError> {
        let base = workspace_path(sandbox, workspace);
        let mut query = format!("follow={follow}");
        if let Some(tail) = tail {
            query.push_str(&format!("&tail={tail}"));
        }
        self.open_stream(&format!("{base}/logs/stream?{query}"))
    }

    pub fn stream_stats(
        &self,
        sandbox: &str,
        workspace: &str,
        interval_ms: u64,
    ) -> Result<FrameStream, ClientError> {
        let base = workspace_path(sandbox, workspace);
        self.open_stream(&format!("{base}/stats/stream?interval_ms={interval_ms}"))
    }

    pub fn stream_snapshot_archive(
        &self,
        sandbox: &str,
        workspace: &str,
        snapshot: &str,
        offset: u64,
    ) -> Result<FrameStream, ClientError> {
        let base = workspace_path(sandbox, workspace);
        self.open_stream(&format!(
            "{base}/snapshots/{}/archive?offset={offset}",
            encode(snapshot)
        ))
    }

    pub fn upload_snapshot_chunk(
        &self,
        target: &SnapshotUploadTarget<'_>,
        chunk: &[u8],
    ) -> Result<serde_json::Value, ClientError> {
        let base = workspace_path(target.sandbox, target.workspace);
        let mut path = format!(
            "{base}/snapshots/import-stream?session={}&offset={}&final={}&replace={}",
            encode(target.session),
            target.offset,
            target.final_chunk,
            target.replace,
        );
        if let Some(name) = target.name {
            path.push_str(&format!("&name={}", encode(name)));
        }
        self.post_bytes(&path, chunk)
    }

    fn open_stream(&self, path: &str) -> Result<FrameStream, ClientError> {
        let mut stream = self.connect_stream()?;
        let request = format!(
            "{} {} HTTP/1.1\r\nHost: enclave\r\n{}: {}\r\n{}: {}\r\n{}{}\
             Upgrade: {}\r\nConnection: Upgrade\r\n\r\n",
            Method::Get.as_str(),
            path,
            PROTOCOL_HEADER,
            PROTOCOL_VERSION,
            CLIENT_HEADER,
            self.config.client_name,
            self.project_header(),
            self.authorization_header(),
            UPGRADE_PROTOCOL,
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|source| ClientError::Io {
                context: "failed to write stream request",
                source,
            })?;
        stream.flush().map_err(|source| ClientError::Io {
            context: "failed to flush stream request",
            source,
        })?;
        let mut reader = BufReader::new(stream);
        let status = read_status(&mut reader)?;
        if status != 101 {
            return Err(read_upgrade_error(&mut reader, status));
        }
        let operation_id = read_headers(&mut reader)?
            .into_iter()
            .find_map(|(name, value)| (name == "enclave-operation-id").then_some(value))
            .unwrap_or_default();
        let _ = flow::send_initial_window(reader.get_mut());
        Ok(FrameStream {
            reader,
            operation_id,
        })
    }
}

/// One chunk of a snapshot archive upload, addressed to an upload session.
pub struct SnapshotUploadTarget<'a> {
    pub sandbox: &'a str,
    pub workspace: &'a str,
    pub session: &'a str,
    pub offset: u64,
    pub final_chunk: bool,
    pub name: Option<&'a str>,
    pub replace: bool,
}

fn workspace_path(sandbox: &str, workspace: &str) -> String {
    format!(
        "/v1/sandboxes/{}/workspaces/{}",
        encode(sandbox),
        encode(workspace)
    )
}
