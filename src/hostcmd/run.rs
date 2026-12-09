//! Running a host command under its deadline.
//!
//! Every spawn Enclave makes for host work goes through here, so the deadline,
//! the output cap, and the structured failure are in one place rather than
//! repeated by each caller.

use super::*;

impl HostCommand {
    /// Run the command, stopping it if it outlives its deadline.
    ///
    /// The child is placed in its own process group so a timeout stops the whole
    /// tree rather than only the process that was started.
    pub(crate) fn run(self) -> Result<HostOutput> {
        self.run_inner(false)
    }

    fn run_inner(self, cancellable: bool) -> Result<HostOutput> {
        // Every host command is a fork and an exec, and on a loaded host that is
        // where a lifecycle operation's time goes. Timing the whole call is what
        // makes that attributable, and it is gated on the perf switch so a normal
        // daemon pays nothing for it.
        let timing = crate::perf::enabled().then(|| crate::perf::Timer::new("hostcmd.run"));
        let result = self.run_timed(cancellable);
        drop(timing);
        result
    }

    fn run_timed(mut self, cancellable: bool) -> Result<HostOutput> {
        let program = self.program.to_string_lossy().into_owned();
        let args = self
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();

        // Resolve bare program names to absolute paths before spawning: the
        // daemon runs as root, so execvp over an inherited PATH would run
        // whatever a user-writable directory planted first. Unresolvable
        // names keep the bare form so the spawn failure names the program.
        let resolved = resolve_program_cached(&program, &self.program);
        let mut command = Command::new(&resolved);
        // Children inherit a standard PATH for any nested lookups they make,
        // for the same reason.
        command.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        for (key, value) in &self.envs {
            command.env(key, value);
        }
        command.args(&self.args);
        command.stdin(if self.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        if self.capture_output {
            command.stdout(Stdio::piped());
            command.stderr(Stdio::piped());
        } else {
            command.stdout(Stdio::null());
            command.stderr(Stdio::null());
        }
        // A timeout has to reach the whole tree. A command that forks would
        // otherwise leave descendants holding the pipes and the workspace.
        let netns_pid = self.netns_pid;
        unsafe {
            use std::os::unix::process::CommandExt;
            command.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(pid) = netns_pid {
                    enter_network_namespace(pid)?;
                }
                Ok(())
            });
        }

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                crate::perf::record_host_command(false, true);
                return Err(HostCommandError {
                    program,
                    args,
                    kind: HostCommandFailure::Spawn,
                    status: None,
                    stderr: error.to_string(),
                    timeout: self.timeout,
                }
                .into());
            }
        };
        let child_pid = child.id();

        // Feed stdin from its own thread: a payload larger than the pipe buffer
        // would otherwise deadlock against a command that writes before it reads.
        let stdin_writer = self.stdin.take().map(|bytes| {
            let mut handle = child.stdin.take().expect("stdin is piped when set");
            std::thread::spawn(move || {
                let _ = handle.write_all(&bytes);
                let _ = handle.flush();
            })
        });

        let readers = if self.capture_output {
            let stdout = child.stdout.take().expect("stdout is piped");
            let stderr = child.stderr.take().expect("stderr is piped");
            let (stdout_sender, stdout_receiver) = std::sync::mpsc::channel();
            let (stderr_sender, stderr_receiver) = std::sync::mpsc::channel();
            let cap = self.output_cap;
            std::thread::spawn(move || {
                let _ = stdout_sender.send(capture::read_capped(stdout, cap));
            });
            std::thread::spawn(move || {
                let _ = stderr_sender.send(capture::read_capped(stderr, cap));
            });
            Some((stdout_receiver, stderr_receiver))
        } else {
            None
        };

        let outcome = if cancellable {
            wait_until_deadline_cancellable(&mut child, self.timeout, &mut || {
                crate::operation::cancellation_requested()
            })
        } else {
            wait_until_deadline(&mut child, self.timeout).map(|finished| {
                if finished {
                    WaitOutcome::Exited
                } else {
                    WaitOutcome::TimedOut
                }
            })
        }
        .with_context(|| format!("failed to wait for host command {}", self.describe()))?;
        let cancelled = matches!(outcome, WaitOutcome::Cancelled);
        let finished = matches!(outcome, WaitOutcome::Exited);

        if !finished {
            // Stop the group, then the process itself in case the group change
            // did not take effect before the deadline.
            unsafe { libc::killpg(child_pid as i32, libc::SIGKILL) };
            let _ = child.kill();
        }
        let status = child
            .wait()
            .with_context(|| format!("failed to reap host command {}", self.describe()))?;
        // Detach the stdin writer instead of joining: a descendant that
        // inherited the stdin read-end after the child was killed would
        // block join() forever past the deadline. Dropping the handle
        // detaches the thread; its write fails with EPIPE once the pipe
        // closes and the thread exits on its own.
        drop(stdin_writer);
        let (stdout, stderr) = match readers {
            Some((stdout_receiver, stderr_receiver)) => (
                stdout_receiver
                    .recv_timeout(OUTPUT_GRACE)
                    .unwrap_or_default(),
                stderr_receiver
                    .recv_timeout(OUTPUT_GRACE)
                    .unwrap_or_default(),
            ),
            None => (Vec::new(), Vec::new()),
        };

        let failed = !status.success() || !finished;
        crate::perf::record_host_command(!finished || cancelled, failed);

        if cancelled {
            return Err(crate::operation::cancelled_error());
        }
        if !finished {
            return Err(HostCommandError {
                program,
                args,
                kind: HostCommandFailure::TimedOut,
                status: status.code(),
                stderr: String::from_utf8_lossy(&stderr).trim().to_string(),
                timeout: self.timeout,
            }
            .into());
        }

        Ok(HostOutput {
            status,
            stdout,
            stderr,
        })
    }

    /// Run the command and fail unless it exited successfully.
    pub(crate) fn run_checked(self) -> Result<HostOutput> {
        self.run_checked_inner(false)
    }

    pub(crate) fn run_checked_cancellable(self) -> Result<HostOutput> {
        self.run_checked_inner(true)
    }

    fn run_checked_inner(self, cancellable: bool) -> Result<HostOutput> {
        let program = self.program.to_string_lossy().into_owned();
        let args = self
            .args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let timeout = self.timeout;
        let output = self.run_inner(cancellable)?;
        if output.status.success() {
            return Ok(output);
        }
        Err(HostCommandError {
            program,
            args,
            kind: HostCommandFailure::ExitStatus,
            status: output.status.code(),
            stderr: output.stderr_text(),
            timeout,
        }
        .into())
    }
}

/// Positive PATH resolutions, cached for the process lifetime: scanning
/// PATH (stat per directory) on every spawn cost two ENOENT probes per
/// missed lookup, and the daemon's PATH does not change under it. Negative
/// results are not cached, so a program installed later is found.
fn resolve_program_cached(program: &str, raw: &std::ffi::OsString) -> std::path::PathBuf {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<std::collections::HashMap<String, std::path::PathBuf>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    if let Ok(hit) = cache.lock() {
        if let Some(path) = hit.get(program) {
            return path.clone();
        }
    }
    match super::command_on_path(program) {
        Some(resolved) => {
            if let Ok(mut map) = cache.lock() {
                map.insert(program.to_string(), resolved.clone());
            }
            resolved
        }
        // Negative results are NOT cached (per the comment above): a
        // program installed later must be found without a daemon restart.
        None => std::path::PathBuf::from(raw),
    }
}
