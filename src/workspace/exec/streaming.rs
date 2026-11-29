use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::workspace::{jobs, workspace_metadata, workspace_runtime_info, ActivityKind};

pub struct StreamingCommand {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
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
    if !workspace.auth_providers.is_empty() || !workspace.env_tokens.is_empty() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Unsupported,
            "streaming exec is unavailable for workspaces with injected credentials; use buffered exec",
        ));
    }
    let runtime = workspace_runtime_info(state_dir, sandbox_selector, workspace_selector)?;
    let effective_cwd = crate::workspace::sanitize_workspace_cwd(cwd);

    let mut job = jobs::JobRecord::new(
        &workspace.sandbox_id,
        &workspace.id,
        jobs::JobMode::Foreground,
        command,
    );
    jobs::persist(state_dir, &job)?;
    crate::workspace::touch_activity(
        state_dir,
        &workspace.sandbox_id,
        &workspace.id,
        ActivityKind::Process,
    )?;

    let exe = std::env::current_exe().context("failed to resolve the enclave executable")?;
    let mut process = Command::new(exe);
    process
        .args(args(&runtime, &effective_cwd, command))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        process.pre_exec(|| {
            if libc::setpgid(0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    let mut child = match process.spawn() {
        Ok(child) => child,
        Err(error) => {
            job.status = jobs::JobStatus::Failed;
            job.error = Some(format!("{error:#}"));
            job.finished_at = Some(crate::workspace::activity_now());
            jobs::persist(state_dir, &job)?;
            return Err(error).context("failed to start streaming workspace command");
        }
    };
    let pid = child.id() as i32;
    job.pid = Some(pid as u32);
    job.starttime_ticks = crate::workspace::session::process_starttime_ticks(pid as u32).ok();
    job.process_group = Some(pid);
    jobs::persist(state_dir, &job)?;

    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    Ok(StreamingCommand {
        child,
        stdin,
        stdout,
        stderr,
        job_id: job.id,
        pgid: pid,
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

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    pub fn cancel(&self) {
        unsafe {
            libc::kill(-self.pgid, libc::SIGTERM);
        }
        let deadline = std::time::Instant::now() + crate::deadlines::runtime_term_grace().get();
        while std::time::Instant::now() < deadline {
            if !crate::workspace::process_group_has_members(
                self.pgid,
                crate::workspace::session::process_starttime_ticks(self.pgid as u32).ok(),
            ) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        unsafe {
            libc::kill(-self.pgid, libc::SIGKILL);
        }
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
    let deadline = std::time::Instant::now() + crate::deadlines::runtime_term_grace().get();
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

fn args(
    runtime: &crate::workspace::WorkspaceRuntimeInfo,
    cwd: &str,
    command: &[String],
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
    args.extend(command.iter().cloned());
    args
}
