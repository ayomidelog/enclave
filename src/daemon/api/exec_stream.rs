//! The framed exec stream: an HTTP upgrade that stays open for one command.
//!
//! The daemon starts the internal namespace helper with piped stdio, forwards
//! stdout and stderr as frames, accepts stdin and control frames, and closes the
//! stream with an exit frame. A write failure or a client disconnect cancels the
//! command's process group.

use std::fs::File;
use std::io::Read;

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use enclave_protocol::exec_stream::{
    ExecStreamControl, ExecStreamExit, ExecStreamMeta, UPGRADE_PROTOCOL,
};
use enclave_protocol::frame::{Frame, FrameType, MAX_FRAME_PAYLOAD};
use enclave_protocol::http::HttpRequest;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::{json, Value};

use super::frame_stream::{parse_window, write_headers, FlowControl, FrameWriter};
use crate::audit::NewEntry;
use crate::daemon::services::DaemonServices;
use crate::daemon::{events, DaemonConfig};
use crate::workspace::{spawn_streaming, RotatingScrubber, StreamInput, StreamingOptions};

use super::error::{Context, Target};

pub(super) struct StreamRequest<'a> {
    pub(super) config: &'a DaemonConfig,
    pub(super) services: &'a DaemonServices,
    pub(super) sandbox: &'a str,
    pub(super) workspace: &'a str,
    pub(super) body: &'a Value,
    pub(super) operation_id: &'a str,
    pub(super) peer_uid: u32,
    pub(super) peer: Option<(u32, i32)>,
    pub(super) connection: Option<u64>,
    pub(super) client: Option<String>,
}

pub(super) fn upgrade(
    stream: &mut UnixStream,
    request: &HttpRequest,
    stream_request: StreamRequest<'_>,
) -> Result<(), ApiError> {
    if request.header("upgrade").map(str::trim) != Some(UPGRADE_PROTOCOL) {
        return Err(ApiError::new(
            ErrorCode::UnsupportedCapability,
            format!("exec streaming requires Upgrade: {UPGRADE_PROTOCOL}"),
        )
        .with_hint("send Upgrade and Connection headers, then read framed output"));
    }
    let argv = parse_argv(stream_request.body)?;
    let cwd = stream_request
        .body
        .get("cwd")
        .and_then(Value::as_str)
        .unwrap_or("/home");
    let strict_cwd = stream_request
        .body
        .get("strict_cwd")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if strict_cwd {
        super::handlers::check_exec_cwd(
            &stream_request.config.state_dir,
            stream_request.sandbox,
            stream_request.workspace,
            cwd,
        )?;
    }
    let pty = stream_request
        .body
        .get("pty")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rows = terminal_dimension(stream_request.body, "rows", 24);
    let cols = terminal_dimension(stream_request.body, "cols", 80);
    // Same env/secret validation as buffered exec (shared parsers); the
    // resolved secret values travel to the helper over a passed fd, never
    // argv, and join the output scrub set in spawn.
    let env = crate::workspace::parse_exec_env(stream_request.body)
        .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
    let secrets = crate::workspace::parse_exec_secrets(stream_request.body)
        .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, format!("{error:#}")))?;
    let mut command = spawn_streaming(
        &stream_request.config.state_dir,
        stream_request.sandbox,
        stream_request.workspace,
        cwd,
        &argv,
        StreamingOptions {
            pty,
            rows,
            cols,
            env,
            secrets,
        },
    )
    .map_err(|error| {
        super::error::from_internal(
            &error,
            &Context {
                target: Target::Exec,
                sandbox: Some(stream_request.sandbox),
                workspace: Some(stream_request.workspace),
                action: "workspace.exec.stream",
            },
        )
    })?;

    if let Err(error) = write_headers(stream, stream_request.operation_id, Some(command.job_id())) {
        command.cancel();
        let _ = command.finish();
        return Err(ApiError::new(ErrorCode::Internal, error.to_string()));
    }
    let writer =
        Arc::new(FrameWriter::new(stream.try_clone().map_err(|error| {
            ApiError::new(ErrorCode::Internal, error.to_string())
        })?));
    let flow = Arc::new(FlowControl::new());
    let done = Arc::new(AtomicBool::new(false));

    if let Err(error) = writer.send_json(
        FrameType::Meta,
        &ExecStreamMeta {
            job_id: command.job_id().to_string(),
            sandbox_id: command.sandbox_id().to_string(),
            workspace_id: command.workspace_id().to_string(),
            operation_id: stream_request.operation_id.to_string(),
            pty,
        },
    ) {
        command.cancel();
        let _ = command.finish();
        return Err(ApiError::new(ErrorCode::Internal, error.to_string()));
    }

    events::operation_started(
        &stream_request.services.events,
        stream_request.operation_id,
        "workspace.exec.stream",
        Some(stream_request.sandbox),
        Some(stream_request.workspace),
    );

    let pgid = command.pgid();
    let secrets = command.secrets().to_vec();
    let workspace = command.workspace().clone();
    let state_dir = stream_request.config.state_dir.clone();
    let pty_input = command.is_pty();
    let pty_control = command.take_pty_control();
    let (stdout, stderr, stdin) = (
        command.take_stdout(),
        command.take_stderr(),
        command.take_stdin(),
    );
    let stdout_secrets = secrets.clone();
    let stdout_workspace = workspace.clone();
    let stdout_state = state_dir.clone();
    let stdout_thread = stdout.map(|stdout| {
        let writer = Arc::clone(&writer);
        let flow = Arc::clone(&flow);
        std::thread::spawn(move || {
            let scrubber = RotatingScrubber::new(&stdout_state, stdout_workspace, &stdout_secrets);
            pump(
                stdout,
                FrameType::Stdout,
                writer,
                flow,
                pgid,
                pty_input,
                scrubber,
            )
        })
    });
    let stderr_thread = stderr.map(|stderr| {
        let writer = Arc::clone(&writer);
        let flow = Arc::clone(&flow);
        std::thread::spawn(move || {
            let scrubber = RotatingScrubber::new(&state_dir, workspace, &secrets);
            pump(
                stderr,
                FrameType::Stderr,
                writer,
                flow,
                pgid,
                false,
                scrubber,
            )
        })
    });
    let input_thread = spawn_input(
        stream,
        stdin,
        pty_control,
        Arc::clone(&writer),
        Arc::clone(&flow),
        Arc::clone(&done),
        pgid,
    );

    let outcome = command.finish();
    done.store(true, Ordering::SeqCst);
    unsafe {
        libc::shutdown(stream.as_raw_fd(), libc::SHUT_RD);
    }
    join(stdout_thread);
    join(stderr_thread);
    let _ = input_thread.join();

    let result = match outcome {
        Ok(exit) => {
            let _ = writer.send_json(
                FrameType::Exit,
                &ExecStreamExit {
                    exit_code: exit.exit_code,
                    duration_ms: exit.duration_ms,
                },
            );
            let state = if exit.exit_code == 0 {
                "succeeded"
            } else {
                "failed"
            };
            record_finished(
                &stream_request,
                state,
                Some(format!("exit code {}", exit.exit_code)),
            );
            Ok(())
        }
        Err(error) => {
            let message = format!("{error:#}");
            let _ = writer.send_json(
                FrameType::Error,
                &json!({ "code": "INTERNAL", "message": message }),
            );
            record_finished(&stream_request, "failed", Some(message));
            Ok(())
        }
    };
    unsafe {
        libc::shutdown(stream.as_raw_fd(), libc::SHUT_WR);
    }
    result
}

fn record_finished(stream_request: &StreamRequest<'_>, state: &str, detail: Option<String>) {
    events::operation_finished(
        &stream_request.services.events,
        stream_request.operation_id,
        "workspace.exec.stream",
        Some(stream_request.sandbox),
        Some(stream_request.workspace),
        state == "succeeded",
        detail.as_deref(),
    );
    let target = format!("{}/{}", stream_request.sandbox, stream_request.workspace);
    if let Err(error) = stream_request.services.audit.append(NewEntry {
        actor_uid: stream_request.peer_uid,
        actor_gid: stream_request.peer.map(|(gid, _)| gid),
        client: stream_request.client.as_deref(),
        connection: stream_request.connection,
        action: "workspace.exec.stream",
        target: &target,
        operation_id: Some(stream_request.operation_id),
        result: state,
        error_code: None,
        details: None,
    }) {
        tracing::warn!("failed to append audit entry: {error:#}");
    }
}

fn terminal_dimension(body: &Value, name: &str, default: u16) -> u16 {
    body.get(name)
        .and_then(Value::as_u64)
        .map(|value| value.clamp(1, 1000) as u16)
        .unwrap_or(default)
}

fn parse_argv(body: &Value) -> Result<Vec<String>, ApiError> {
    let argv = body
        .get("argv")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidArgument, "missing 'argv' array"))?;
    let argv: Vec<String> = argv
        .iter()
        .map(|item| {
            item.as_str().map(str::to_string).ok_or_else(|| {
                ApiError::new(ErrorCode::InvalidArgument, "'argv' must contain strings")
            })
        })
        .collect::<Result<_, _>>()?;
    if argv.is_empty() {
        return Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "streaming exec requires a command",
        ));
    }
    Ok(argv)
}

fn pump(
    mut reader: impl Read,
    kind: FrameType,
    writer: Arc<FrameWriter>,
    flow: Arc<FlowControl>,
    pgid: i32,
    pty: bool,
    mut scrubber: RotatingScrubber,
) {
    let mut buffer = vec![0_u8; MAX_FRAME_PAYLOAD];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => {
                let tail = scrubber.finish();
                if !tail.is_empty() && writer.send_data(&flow, kind, &tail).is_err() {
                    crate::workspace::cancel_group(pgid);
                }
                return;
            }
            Ok(read) => {
                let clean = scrubber.push(&buffer[..read]);
                if !clean.is_empty() && writer.send_data(&flow, kind, &clean).is_err() {
                    crate::workspace::cancel_group(pgid);
                    return;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if pty && error.raw_os_error() == Some(libc::EIO) => {
                let tail = scrubber.finish();
                if !tail.is_empty() {
                    let _ = writer.send_data(&flow, kind, &tail);
                }
                return;
            }
            Err(_) => {
                crate::workspace::cancel_group(pgid);
                return;
            }
        }
    }
}

fn spawn_input(
    stream: &UnixStream,
    mut stdin: Option<StreamInput>,
    pty: Option<File>,
    writer: Arc<FrameWriter>,
    flow: Arc<FlowControl>,
    done: Arc<AtomicBool>,
    pgid: i32,
) -> std::thread::JoinHandle<()> {
    let mut reader = match stream.try_clone() {
        Ok(reader) => reader,
        Err(_) => return std::thread::spawn(|| {}),
    };
    std::thread::spawn(move || {
        while !done.load(Ordering::SeqCst) {
            match Frame::decode(&mut reader) {
                Ok(Some(frame)) => match frame.frame_type {
                    FrameType::Stdin => {
                        if frame.payload.is_empty() {
                            stdin.take();
                        } else if let Some(pipe) = stdin.as_mut() {
                            if pipe
                                .write_all(&frame.payload)
                                .and_then(|_| pipe.flush())
                                .is_err()
                            {
                                stdin.take();
                            }
                        }
                    }
                    FrameType::Control => handle_control(
                        &frame.payload,
                        &mut stdin,
                        pty.as_ref(),
                        &writer,
                        &flow,
                        pgid,
                    ),
                    FrameType::Window => {
                        if let Some(bytes) = parse_window(&frame.payload) {
                            flow.grant(bytes);
                        }
                    }
                    FrameType::Ping => {
                        let _ = writer.send(FrameType::Ping, &frame.payload);
                    }
                    _ => {}
                },
                Ok(None) => {
                    flow.close();
                    if !done.load(Ordering::SeqCst) {
                        crate::workspace::cancel_group(pgid);
                    }
                    return;
                }
                Err(_) => {
                    flow.close();
                    if !done.load(Ordering::SeqCst) {
                        crate::workspace::cancel_group(pgid);
                    }
                    return;
                }
            }
        }
        drop(stdin);
    })
}

fn handle_control(
    payload: &[u8],
    stdin: &mut Option<StreamInput>,
    pty: Option<&File>,
    writer: &FrameWriter,
    flow: &FlowControl,
    pgid: i32,
) {
    let control: ExecStreamControl = match serde_json::from_slice(payload) {
        Ok(control) => control,
        Err(error) => {
            let _ = writer.send_json(
                FrameType::Error,
                &json!({ "code": "INVALID_ARGUMENT", "message": format!("invalid control frame: {error}") }),
            );
            return;
        }
    };
    if control.close_stdin == Some(true) {
        stdin.take();
    }
    if let Some(signal) = control.signal.as_deref() {
        if let Some(signal) = parse_signal(signal) {
            unsafe {
                libc::kill(-pgid, signal);
            }
        }
    }
    if control.cancel == Some(true) {
        stdin.take();
        flow.close();
        crate::workspace::cancel_group(pgid);
    }
    if let Some(resize) = control.resize {
        match pty {
            Some(master) => {
                if let Err(error) = crate::workspace::resize_pty(master, resize.cols, resize.rows) {
                    let _ = writer.send_json(
                        FrameType::Error,
                        &json!({
                            "code": "INTERNAL",
                            "message": format!("resize failed: {error:#}")
                        }),
                    );
                }
            }
            None => {
                let _ = writer.send_json(
                    FrameType::Error,
                    &json!({
                        "code": "UNSUPPORTED_CAPABILITY",
                        "message": "PTY resize requires a PTY stream"
                    }),
                );
            }
        }
    }
}

fn parse_signal(raw: &str) -> Option<i32> {
    super::processes::signal_number(raw)
}

fn join(thread: Option<std::thread::JoinHandle<()>>) {
    if let Some(thread) = thread {
        let _ = thread.join();
    }
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/exec_stream.rs"]
mod tests;
