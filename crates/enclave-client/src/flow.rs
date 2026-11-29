use std::io::Write;
use std::os::unix::net::UnixStream;

use enclave_protocol::frame::{Frame, FrameType};

pub(crate) const INITIAL_WINDOW_BYTES: usize = 1024 * 1024;

pub(crate) fn send_window(writer: &mut UnixStream, bytes: usize) -> std::io::Result<()> {
    let payload = (bytes.min(u32::MAX as usize) as u32).to_be_bytes();
    Frame::new(FrameType::Window, payload.to_vec()).encode(writer)
}

pub(crate) fn granted(frame: &Frame) -> Option<usize> {
    matches!(
        frame.frame_type,
        FrameType::Stdout | FrameType::Stderr | FrameType::Event
    )
    .then_some(frame.payload.len())
}

pub(crate) fn send_initial_window(writer: &mut UnixStream) -> std::io::Result<()> {
    send_window(writer, INITIAL_WINDOW_BYTES)?;
    writer.flush()
}
