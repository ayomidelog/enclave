//! The framed exec stream: an HTTP upgrade that stays open for one command.
//!
//! The daemon starts the internal namespace helper with piped stdio, forwards
//! stdout and stderr as frames, accepts stdin and control frames, and closes the
//! stream with an exit frame. A write failure or a client disconnect cancels the
//! command's process group. A watchdog thread covers the cases the socket
//! cannot report: a client that goes silent without closing, and an
//! operation cancelled through the control API. The handler's joins on its
//! pump threads are bounded, so a grandchild holding the command's pipes
//! open cannot wedge the worker after the command itself has exited.

use std::fs::File;
use std::io::Read;

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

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
    let (stdout_done, stdout_rx) = mpsc::channel();
    let stdout_thread = stdout.map(|stdout| {
        let writer = Arc::clone(&writer);
        let flow = Arc::clone(&flow);
        let tx = stdout_done.clone();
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
            );
            let _ = tx.send(());
        })
    });
    let (stderr_done, stderr_rx) = mpsc::channel();
    let stderr_thread = stderr.map(|stderr| {
        let writer = Arc::clone(&writer);
        let flow = Arc::clone(&flow);
        let tx = stderr_done.clone();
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
            );
            let _ = tx.send(());
        })
    });
    let last_client_frame = Arc::new(AtomicU64::new(now_millis()));
    let input_thread = spawn_input(
        stream,
        stdin,
        pty_control,
        Arc::clone(&writer),
        Arc::clone(&flow),
        Arc::clone(&done),
        Arc::clone(&last_client_frame),
        pgid,
    );
    // Detached on purpose: the watchdog ends when `done` is set after the
    // command exits, and a wedged socket write can only ever cost this
    // thread, never the handler.
    {
        let writer = Arc::clone(&writer);
        let flow = Arc::clone(&flow);
        let done = Arc::clone(&done);
        let last_client_frame = Arc::clone(&last_client_frame);
        let services = stream_request.services.clone();
        let operation_id = stream_request.operation_id.to_string();
        std::thread::spawn(move || {
            watchdog(
                writer,
                flow,
                done,
                last_client_frame,
                services,
                &operation_id,
                pgid,
            )
        });
    }

    let outcome = command.finish();
    done.store(true, Ordering::SeqCst);
    unsafe {
        libc::shutdown(stream.as_raw_fd(), libc::SHUT_RD);
    }
    // The pumps read the command's pipes. A grandchild that inherited them
    // and outlived its parent — a daemonized server is the common case —
    // keeps a pump blocked in read long after the command exited, and
    // joining unbounded would wedge this worker thread and the operation
    // registration with it. Wait a grace period, then detach: the thread
    // ends when the pipe closes or its next write fails, and the log says
    // it was detached. The input reader is bounded the same way even
    // though the shutdown above normally releases it at once.
    let join_grace = Duration::from_secs(10);
    join_bounded(stdout_thread.map(|_| stdout_rx), join_grace, "stdout pump");
    join_bounded(stderr_thread.map(|_| stderr_rx), join_grace, "stderr pump");
    join_bounded(Some(input_thread), join_grace, "input reader");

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

#[allow(clippy::too_many_arguments)]
fn spawn_input(
    stream: &UnixStream,
    mut stdin: Option<StreamInput>,
    pty: Option<File>,
    writer: Arc<FrameWriter>,
    flow: Arc<FlowControl>,
    done: Arc<AtomicBool>,
    last_client_frame: Arc<AtomicU64>,
    pgid: i32,
) -> mpsc::Receiver<()> {
    let (finished, receiver) = mpsc::channel();
    let mut reader = match stream.try_clone() {
        Ok(reader) => reader,
        Err(_) => return receiver,
    };
    std::thread::spawn(move || {
        while !done.load(Ordering::SeqCst) {
            match Frame::decode(&mut reader) {
                Ok(Some(frame)) => {
                    last_client_frame.store(now_millis(), Ordering::SeqCst);
                    match frame.frame_type {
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
                    }
                }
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
        let _ = finished.send(());
    });
    receiver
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

/// Wait for a stream thread to finish, but only for `grace`.
///
/// The threads this joins can block in places no shutdown signal reaches: a
/// pump reading a pipe a daemonized grandchild still holds open, an input
/// reader whose socket write is stuck behind a client that stopped reading.
/// Joining those unbounded wedged the handler thread, and with it the
/// worker and the in-flight operation registration, indefinitely. On
/// timeout the thread is detached instead: it ends when its pipe closes or
/// its next write fails, and the warning leaves a trace of why the handler
/// stopped waiting.
fn join_bounded(stream_thread: Option<mpsc::Receiver<()>>, grace: Duration, what: &str) {
    let Some(receiver) = stream_thread else {
        return;
    };
    match receiver.recv_timeout(grace) {
        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
        Err(mpsc::RecvTimeoutError::Timeout) => {
            tracing::warn!(
                what,
                grace_ms = grace.as_millis() as u64,
                "exec stream {what} did not exit after the command finished; detaching it"
            );
        }
    }
}

/// Bound the handler's wait on the threads that serve one stream, and reap
/// the command when the client stops answering.
///
/// Three exits, checked several times a second: the handler is done (the
/// command exited on its own), the operation was cancelled through the
/// control API or a drain (the handler previously never looked, so a
/// cancelled stream ran until its command felt like exiting), and the
/// client went silent past the liveness deadline. Silence is measured in
/// frames received, so a busy stream whose client keeps granting Window
/// credit never trips it, while a socket kept open by a pool after its
/// owner died — no EOF will ever arrive on that one — is cancelled and its
/// process group reaped. The periodic Ping is what a healthy idle client
/// answers; the stock clients reply to it from their read loops.
#[allow(clippy::too_many_arguments)]
fn watchdog(
    writer: Arc<FrameWriter>,
    flow: Arc<FlowControl>,
    done: Arc<AtomicBool>,
    last_client_frame: Arc<AtomicU64>,
    services: DaemonServices,
    operation_id: &str,
    pgid: i32,
) {
    let liveness = crate::deadlines::stream_client_liveness().get();
    let ping_interval = Duration::from_secs(30)
        .min(liveness / 4)
        .max(Duration::from_secs(1));
    let mut last_ping = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(250));
        if done.load(Ordering::SeqCst) {
            return;
        }
        if services
            .active_operations
            .get(operation_id)
            .is_some_and(|operation| operation.cancel_requested())
        {
            tracing::info!(
                operation_id,
                "exec stream operation cancelled; cancelling its command"
            );
            flow.close();
            crate::workspace::cancel_group(pgid);
            return;
        }
        let silent_for = Duration::from_millis(
            now_millis().saturating_sub(last_client_frame.load(Ordering::SeqCst)),
        );
        if silent_for > liveness {
            tracing::warn!(
                operation_id,
                silent_ms = silent_for.as_millis() as u64,
                "exec stream client silent past the liveness deadline; cancelling its command"
            );
            flow.close();
            crate::workspace::cancel_group(pgid);
            return;
        }
        if last_ping.elapsed() >= ping_interval {
            last_ping = Instant::now();
            let _ = writer.send(FrameType::Ping, &[]);
        }
    }
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "../../../tests/src/daemon/api/exec_stream.rs"]
mod tests;
