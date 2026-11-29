//! Shared plumbing for connections upgraded to `enclave-stream/1`.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use enclave_protocol::exec_stream::{CONTENT_TYPE, UPGRADE_PROTOCOL};
use enclave_protocol::frame::{Frame, FrameType};
use enclave_protocol::version::PROTOCOL_VERSION;

pub(super) fn write_headers(
    stream: &mut UnixStream,
    operation_id: &str,
    job_id: Option<&str>,
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: {UPGRADE_PROTOCOL}\r\n\
         Connection: Upgrade\r\n\
         Content-Type: {CONTENT_TYPE}\r\n\
         Enclave-Protocol: {PROTOCOL_VERSION}\r\n\
         Enclave-Operation-Id: {operation_id}\r\n"
    )?;
    if let Some(job_id) = job_id {
        write!(stream, "Enclave-Job-Id: {job_id}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.flush()
}

pub(super) struct FrameWriter {
    stream: Mutex<UnixStream>,
}

impl FrameWriter {
    pub(super) fn new(stream: UnixStream) -> Self {
        Self {
            stream: Mutex::new(stream),
        }
    }

    pub(super) fn send(&self, kind: FrameType, payload: &[u8]) -> std::io::Result<()> {
        let mut stream = self
            .stream
            .lock()
            .map_err(|_| std::io::Error::other("frame writer poisoned"))?;
        Frame::new(kind, payload.to_vec()).encode(&mut *stream)
    }

    pub(super) fn send_json<T: serde::Serialize>(
        &self,
        kind: FrameType,
        value: &T,
    ) -> std::io::Result<()> {
        let payload = serde_json::to_vec(value)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        self.send(kind, &payload)
    }
}

pub(super) struct Upgrade {
    writer: Arc<FrameWriter>,
    done: Arc<AtomicBool>,
    monitor: std::thread::JoinHandle<()>,
}

impl Upgrade {
    pub(super) fn start(stream: &UnixStream) -> std::io::Result<Self> {
        let writer = Arc::new(FrameWriter::new(stream.try_clone()?));
        let done = Arc::new(AtomicBool::new(false));
        let mut reader = stream.try_clone()?;
        let monitor_done = Arc::clone(&done);
        let monitor_writer = Arc::clone(&writer);
        let monitor = std::thread::spawn(move || loop {
            match Frame::decode(&mut reader) {
                Ok(Some(frame)) => match frame.frame_type {
                    FrameType::Control => {
                        if control_cancels(&frame.payload) {
                            monitor_done.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                    FrameType::Ping => {
                        let _ = monitor_writer.send(FrameType::Ping, &frame.payload);
                    }
                    _ => {}
                },
                Ok(None) | Err(_) => {
                    monitor_done.store(true, Ordering::SeqCst);
                    return;
                }
            }
        });
        Ok(Self {
            writer,
            done,
            monitor,
        })
    }

    pub(super) fn writer(&self) -> Arc<FrameWriter> {
        Arc::clone(&self.writer)
    }

    pub(super) fn cancelled(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    pub(super) fn finish(self, stream: &UnixStream) {
        unsafe {
            libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(stream), libc::SHUT_RD);
        }
        let _ = self.monitor.join();
        let _ = self
            .writer
            .send_json(FrameType::Exit, &serde_json::json!({ "exit_code": 0 }));
    }

    /// Wait for cancellation or the next poll interval.
    pub(super) fn sleep(&self, duration: Duration) {
        let deadline = std::time::Instant::now() + duration;
        while !self.cancelled() && std::time::Instant::now() < deadline {
            std::thread::sleep(
                Duration::from_millis(20)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            );
        }
    }
}

fn control_cancels(payload: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(payload)
        .ok()
        .and_then(|value| value.get("cancel").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}
