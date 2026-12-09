use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::workspace::{
    jobs, workspace_metadata, workspace_runtime_info, ActivityKind, WorkspaceMetadata,
};

use super::pty;

#[derive(Debug, Clone)]
pub struct StreamingOptions {
    pub pty: bool,
    pub rows: u16,
    pub cols: u16,
    /// Caller-supplied environment for the command (validated like buffered exec).
    pub env: Vec<(String, String)>,
    /// Per-command secret references, resolved at spawn like buffered exec.
    pub secrets: Vec<super::WorkspaceExecSecret>,
}

impl Default for StreamingOptions {
    fn default() -> Self {
        Self {
            pty: false,
            env: Vec::new(),
            secrets: Vec::new(),
            rows: 24,
            cols: 80,
        }
    }
}

pub enum StreamInput {
    Pipe(ChildStdin),
    Pty(File),
}

impl StreamInput {
    pub fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Pipe(pipe) => pipe.write_all(data),
            Self::Pty(master) => master.write_all(data),
        }
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Pipe(pipe) => pipe.flush(),
            Self::Pty(master) => master.flush(),
        }
    }
}

pub enum StreamOutput {
    Pipe(ChildStdout),
    Pty(File),
}

impl Read for StreamOutput {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Pipe(pipe) => pipe.read(buffer),
            Self::Pty(master) => master.read(buffer),
        }
    }
}

pub struct StreamingCommand {
    child: Child,
    stdin: Option<StreamInput>,
    stdout: Option<StreamOutput>,
    stderr: Option<ChildStderr>,
    pty: Option<File>,
    secrets: Vec<String>,
    workspace: WorkspaceMetadata,
    job_id: String,
    pgid: i32,
    started: std::time::Instant,
    sandbox_id: String,
    workspace_id: String,
    state_dir: std::path::PathBuf,
}

pub struct StreamingExit {
    pub exit_code: i32,
    pub duration_ms: u64,
}

pub fn spawn(
    state_dir: &std::path::Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    cwd: &str,
    command: &[String],
    options: StreamingOptions,
) -> Result<StreamingCommand> {
    if command.is_empty() {
        bail!("streaming exec requires a command");
    }
    let workspace = workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    if !workspace.status.is_running() {
        bail!(
            "workspace '{}' is {}; start workspace first",
            workspace.id,
            workspace.status.as_str()
        );
    }
    let runtime = workspace_runtime_info(state_dir, sandbox_selector, workspace_selector)?;
    let injected = super::credentials::refresh(state_dir, &workspace, runtime.runtime_pid)?;
    super::credentials::record_injection(state_dir, &workspace, &injected);
    let mut secrets: Vec<String> = injected
        .into_iter()
        .map(|credential| credential.token)
        .filter(|token| !token.is_empty())
        .collect();
    // Per-command secrets/env (stream parity with buffered exec): resolved
    // values join the scrub set and ride to the helper over a passed fd,
    // never argv (cmdline is readable by same-uid processes).
    let resolved_secrets =
        super::credentials::resolve_exec_secrets(state_dir, &workspace, &options.secrets)?;
    let mut helper_env: Vec<(String, String)> = options.env.clone();
    for secret in &resolved_secrets {
        if !secret.token.is_empty() {
            secrets.push(secret.token.clone());
        }
        if !helper_env.iter().any(|(name, _)| name == &secret.env_var) {
            helper_env.push((secret.env_var.clone(), secret.token.clone()));
        }
    }
    for (_, value) in &options.env {
        if !value.is_empty() {
            secrets.push(value.clone());
        }
    }
    let effective_cwd = crate::workspace::sanitize_workspace_cwd(cwd);

    let logged_command: Vec<String> = command
        .iter()
        .map(|arg| super::credentials::redact(&secrets, arg))
        .collect();
    let mut job = jobs::JobRecord::new(
        &workspace.sandbox_id,
        &workspace.id,
        jobs::JobMode::Foreground,
        &logged_command,
    );
    jobs::persist(state_dir, &job)?;
    crate::workspace::touch_activity(
        state_dir,
        &workspace.sandbox_id,
        &workspace.id,
        ActivityKind::Process,
    )?;

    let pty = if options.pty {
        Some(pty::open(options.rows, options.cols)?)
    } else {
        None
    };
    let slave_fd = pty.as_ref().map(|pair| pair.slave.as_raw_fd());
    let ready = if pty.is_some() {
        let (reader, writer) =
            UnixStream::pair().context("failed to create the pty readiness pipe")?;
        pty::inherit(&writer)?;
        Some((reader, writer))
    } else {
        None
    };
    let ready_fd = ready.as_ref().map(|(_, writer)| writer.as_raw_fd());
    // Env/secrets channel: a socketpair whose read end the helper inherits
    // as --env-fd. The JSON payload is written after spawn (the helper
    // reads it to EOF before exec'ing the command).
    let (env_reader, env_writer) = if helper_env.is_empty() {
        (None, None)
    } else {
        let (reader, writer) =
            UnixStream::pair().context("failed to create the stream env channel")?;
        use std::os::fd::AsRawFd;
        let fd = reader.as_raw_fd();
        // Survive the helper exec: clear CLOEXEC on the read end.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        }
        (Some(reader), Some(writer))
    };
    let env_fd = env_reader.as_ref().map(|reader| {
        use std::os::fd::AsRawFd;
        reader.as_raw_fd()
    });
    let exe = std::env::current_exe().context("failed to resolve the enclave executable")?;
    let mut process = Command::new(exe);
    process
        .args(args(
            &runtime,
            &effective_cwd,
            command,
            slave_fd,
            ready_fd,
            env_fd,
        ))
        .stderr(Stdio::piped())
        .stdin(if pty.is_some() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(if pty.is_some() {
            Stdio::null()
        } else {
            Stdio::piped()
        });
    unsafe {
        process.pre_exec(|| {
            if libc::setpgid(0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    let spawn_result = process.spawn();
    if let Some(mut writer) = env_writer {
        use std::io::Write as _;
        let payload = serde_json::json!({ "env": helper_env });
        let _ = writeln!(writer, "{payload}");
        drop(writer);
    }
    let mut child = match spawn_result {
        Ok(child) => child,
        Err(error) => {
            job.status = jobs::JobStatus::Failed;
            job.error = Some(format!("{error:#}"));
            job.finished_at = Some(crate::workspace::activity_now());
            jobs::persist(state_dir, &job)?;
            return Err(error).context("failed to start streaming workspace command");
        }
    };
    let helper_pid = child.id() as i32;
    let pgid = match ready {
        Some((reader, writer)) => {
            drop(writer);
            match read_pty_pid(reader) {
                Ok(pid) => pid,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    job.status = jobs::JobStatus::Failed;
                    job.error = Some(format!("{error:#}"));
                    job.finished_at = Some(crate::workspace::activity_now());
                    jobs::persist(state_dir, &job)?;
                    return Err(error);
                }
            }
        }
        None => helper_pid,
    };
    job.pid = Some(pgid as u32);
    job.starttime_ticks = crate::workspace::session::process_starttime_ticks(pgid as u32).ok();
    job.process_group = Some(pgid);
    jobs::persist(state_dir, &job)?;

    let stderr = child.stderr.take();
    let (stdin, stdout, pty_control) = match pty {
        Some(pair) => {
            drop(pair.slave);
            let input = pair
                .master
                .try_clone()
                .context("failed to clone the pty master for input")?;
            let output = pair
                .master
                .try_clone()
                .context("failed to clone the pty master for output")?;
            (
                Some(StreamInput::Pty(input)),
                Some(StreamOutput::Pty(output)),
                Some(pair.master),
            )
        }
        None => (
            child.stdin.take().map(StreamInput::Pipe),
            child.stdout.take().map(StreamOutput::Pipe),
            None,
        ),
    };
    Ok(StreamingCommand {
        child,
        stdin,
        stdout,
        stderr,
        pty: pty_control,
        secrets,
        workspace: workspace.clone(),
        job_id: job.id,
        pgid,
        started: std::time::Instant::now(),
        sandbox_id: workspace.sandbox_id,
        workspace_id: workspace.id,
        state_dir: state_dir.to_path_buf(),
    })
}

impl StreamingCommand {
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn pgid(&self) -> i32 {
        self.pgid
    }

    pub fn secrets(&self) -> &[String] {
        &self.secrets
    }

    pub fn workspace(&self) -> &WorkspaceMetadata {
        &self.workspace
    }

    pub fn is_pty(&self) -> bool {
        self.pty.is_some()
    }

    pub fn take_stdin(&mut self) -> Option<StreamInput> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<StreamOutput> {
        self.stdout.take()
    }

    pub fn take_pty_control(&mut self) -> Option<File> {
        self.pty.take()
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    pub fn cancel(&self) {
        cancel_group(self.pgid);
    }

    pub fn finish(mut self) -> Result<StreamingExit> {
        let status = self
            .child
            .wait()
            .context("failed waiting for streaming workspace command")?;
        let exit_code = status
            .code()
            .unwrap_or_else(|| status.signal().map(|signal| 128 + signal).unwrap_or(1));
        let mut job = jobs::load(&self.state_dir, &self.job_id)?;
        job.status = if exit_code == 0 {
            jobs::JobStatus::Exited
        } else {
            jobs::JobStatus::Failed
        };
        job.exit_code = Some(exit_code);
        job.finished_at = Some(crate::workspace::activity_now());
        jobs::persist(&self.state_dir, &job)?;
        crate::workspace::touch_activity(
            &self.state_dir,
            &self.sandbox_id,
            &self.workspace_id,
            ActivityKind::Process,
        )?;
        Ok(StreamingExit {
            exit_code,
            duration_ms: self.started.elapsed().as_millis() as u64,
        })
    }
}

pub fn cancel_group(pgid: i32) {
    unsafe {
        libc::kill(-pgid, libc::SIGTERM);
    }
    let deadline = std::time::Instant::now() + crate::deadlines::cancel_term_grace().get();
    while std::time::Instant::now() < deadline {
        if !crate::workspace::process_group_has_members(
            pgid,
            crate::workspace::session::process_starttime_ticks(pgid as u32).ok(),
        ) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    }
}

fn read_pty_pid(reader: UnixStream) -> Result<i32> {
    reader.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut line = String::new();
    BufReader::new(reader)
        .read_line(&mut line)
        .context("failed to read the pty command pid")?;
    let pid = line
        .trim()
        .parse::<i32>()
        .context("pty helper reported an invalid command pid")?;
    if pid <= 0 {
        bail!("pty helper reported an invalid command pid");
    }
    Ok(pid)
}

fn args(
    runtime: &crate::workspace::WorkspaceRuntimeInfo,
    cwd: &str,
    command: &[String],
    pty_slave_fd: Option<i32>,
    ready_fd: Option<i32>,
    env_fd: Option<i32>,
) -> Vec<String> {
    let mut args = vec![
        "internal".to_string(),
        "workspace-command".to_string(),
        "--runtime-pid".to_string(),
        runtime.runtime_pid.to_string(),
        "--runtime-starttime-ticks".to_string(),
        runtime.runtime_starttime_ticks.to_string(),
        "--cwd".to_string(),
        cwd.to_string(),
        "--sandbox-id".to_string(),
        runtime.sandbox_id.clone(),
        "--workspace-id".to_string(),
        runtime.workspace_id.clone(),
    ];
    if let Some(cgroup_path) = runtime.cgroup_path.as_deref() {
        args.push("--cgroup-path".to_string());
        args.push(cgroup_path.to_string());
    }
    if let Some(fd) = pty_slave_fd {
        args.push("--pty-slave-fd".to_string());
        args.push(fd.to_string());
    }
    if let Some(fd) = ready_fd {
        args.push("--ready-fd".to_string());
        args.push(fd.to_string());
    }
    if let Some(fd) = env_fd {
        args.push("--env-fd".to_string());
        args.push(fd.to_string());
    }
    args.extend(command.iter().cloned());
    args
}
