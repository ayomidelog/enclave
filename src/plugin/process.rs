use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use super::manifest::{artifact_root, PluginView};
use super::sandbox::PluginSandbox;

pub(crate) const PLUGIN_PROTOCOL_VERSION: u64 = 1;
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_STDERR_LINE: usize = 4096;

pub(crate) fn plugin_data_dir(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("plugin-data").join(name)
}

pub(crate) fn ensure_data_dir(state_dir: &Path, name: &str) -> Result<PathBuf> {
    if name.is_empty() || name == "." || name == ".." || Path::new(name).components().count() != 1 {
        bail!("plugin name {name:?} is unsafe for its data directory");
    }
    let path = plugin_data_dir(state_dir, name);
    let parent = path
        .parent()
        .expect("plugin data path has a parent")
        .to_path_buf();
    fs::create_dir_all(&parent)
        .with_context(|| format!("failed to create {}", parent.display()))?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "plugin data directory {} must not be a symlink",
                path.display()
            )
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!("plugin data path {} is not a directory", path.display())
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&path).with_context(|| {
                format!("failed to create plugin data directory {}", path.display())
            })?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()))
        }
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to secure plugin data directory {}", path.display()))?;
    let parent = fs::canonicalize(&parent)
        .with_context(|| format!("failed to resolve {}", parent.display()))?;
    let path =
        fs::canonicalize(&path).with_context(|| format!("failed to resolve {}", path.display()))?;
    if !path.starts_with(&parent) {
        bail!(
            "plugin data directory {} escapes {}",
            path.display(),
            parent.display()
        );
    }
    Ok(path)
}

pub(crate) fn plugin_root(plugin: &PluginView) -> PathBuf {
    artifact_root(Path::new(&plugin.path)).to_path_buf()
}

pub(crate) fn call_oneshot(
    state_dir: &Path,
    plugin: &PluginView,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value> {
    let data_dir = ensure_data_dir(state_dir, &plugin.name)?;
    let root = plugin_root(plugin);
    let mut sandbox = PluginSandbox::prepare(
        &plugin.name,
        &root,
        &data_dir,
        &plugin.permissions,
        plugin.mode,
    )
    .with_context(|| format!("failed to prepare plugin {}", plugin.name))?;
    let cgroup = sandbox.cgroup().map(Path::to_path_buf);
    let timeout = Duration::from_secs(plugin.timeout_secs.unwrap_or(10));
    let deadline = Instant::now() + timeout;
    let mut command = Command::new(&plugin.command);
    command
        .args(&plugin.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    unsafe {
        command.pre_exec(move || sandbox.apply());
    }
    let mut child = spawn_with_retry(&mut command)
        .with_context(|| format!("failed to start plugin {}", plugin.name))?;
    if let Some(cgroup) = cgroup.as_deref() {
        if let Err(error) = super::cgroup::place_in_cgroup(cgroup, child.id()) {
            kill_group(&mut child);
            return Err(error);
        }
    }
    let pipes = (|| -> Result<_> {
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("plugin {} stdin is unavailable", plugin.name))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("plugin {} stdout is unavailable", plugin.name))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow::anyhow!("plugin {} stderr is unavailable", plugin.name))?;
        set_nonblocking(stdin.as_raw_fd())?;
        set_nonblocking(stdout.as_raw_fd())?;
        set_nonblocking(stderr.as_raw_fd())?;
        Ok((stdin, stdout, stderr))
    })();
    let (mut stdin, mut stdout, mut stderr) = match pipes {
        Ok(pipes) => pipes,
        Err(error) => {
            kill_group(&mut child);
            return Err(error);
        }
    };

    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let mut request_bytes = serde_json::to_vec(&request)?;
    request_bytes.push(b'\n');
    if let Err(error) = write_all_deadline(&mut stdin, &request_bytes, deadline, &plugin.name) {
        kill_group(&mut child);
        return Err(error);
    }
    // A oneshot call sends exactly one request and then waits for the child to
    // exit, so the request pipe is closed here: a plugin that reads stdin to
    // EOF would otherwise never terminate.
    drop(stdin);

    let mut response = Vec::new();
    let mut errors = Vec::new();
    loop {
        if let Err(error) = drain(&mut stdout, &mut response, MAX_RESPONSE_BYTES, true) {
            kill_group(&mut child);
            return Err(error.context(format!("plugin {} output is invalid", plugin.name)));
        }
        let _ = drain(&mut stderr, &mut errors, MAX_STDERR_BYTES, false);
        if crate::operation::cancellation_detected() || crate::operation::check_cancelled().is_err()
        {
            kill_group(&mut child);
            let _ = super::logs::append(state_dir, &plugin.name, "cancelled");
            return Err(crate::operation::cancelled_error());
        }
        if let Some(status) = child.try_wait()? {
            if let Err(error) = drain(&mut stdout, &mut response, MAX_RESPONSE_BYTES, true) {
                return Err(error.context(format!("plugin {} output is invalid", plugin.name)));
            }
            let _ = drain(&mut stderr, &mut errors, MAX_STDERR_BYTES, false);
            if !errors.is_empty() {
                let _ = super::logs::append(
                    state_dir,
                    &plugin.name,
                    String::from_utf8_lossy(&errors).trim(),
                );
            }
            if !status.success() {
                return Err(unavailable(format!(
                    "plugin {} failed ({}): {}",
                    plugin.name,
                    status,
                    String::from_utf8_lossy(&errors).trim()
                )));
            }
            return parse_response(plugin, &response);
        }
        let now = Instant::now();
        if now >= deadline {
            kill_group(&mut child);
            let message = format!(
                "plugin {} exceeded its {}s timeout",
                plugin.name,
                timeout.as_secs()
            );
            let _ = super::logs::append(state_dir, &plugin.name, &message);
            return Err(unavailable(message));
        }
        let wait = (deadline - now).min(POLL_INTERVAL);
        let _ = poll_readable(&[stdout.as_raw_fd(), stderr.as_raw_fd()], wait)?;
    }
}

pub(crate) struct LongLivedProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: std::process::ChildStdout,
    buffer: Vec<u8>,
    finished: bool,
    plugin: String,
    stderr_thread: Option<std::thread::JoinHandle<()>>,
}

impl LongLivedProcess {
    pub(crate) fn spawn(state_dir: &Path, plugin: &PluginView) -> Result<Self> {
        let data_dir = ensure_data_dir(state_dir, &plugin.name)?;
        let root = plugin_root(plugin);
        let mut sandbox = PluginSandbox::prepare(
            &plugin.name,
            &root,
            &data_dir,
            &plugin.permissions,
            plugin.mode,
        )
        .with_context(|| format!("failed to prepare plugin {}", plugin.name))?;
        let cgroup = sandbox.cgroup().map(Path::to_path_buf);
        let mut command = Command::new(&plugin.command);
        command
            .args(&plugin.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        unsafe {
            command.pre_exec(move || sandbox.apply());
        }
        let mut child = spawn_with_retry(&mut command)
            .with_context(|| format!("failed to start plugin {}", plugin.name))?;
        if let Some(cgroup) = cgroup.as_deref() {
            if let Err(error) = super::cgroup::place_in_cgroup(cgroup, child.id()) {
                kill_group(&mut child);
                return Err(error);
            }
        }
        let pipes =
            (|| -> Result<_> {
                let stdin = child.stdin.take().ok_or_else(|| {
                    anyhow::anyhow!("plugin {} stdin is unavailable", plugin.name)
                })?;
                let stdout = child.stdout.take().ok_or_else(|| {
                    anyhow::anyhow!("plugin {} stdout is unavailable", plugin.name)
                })?;
                set_nonblocking(stdin.as_raw_fd())?;
                set_nonblocking(stdout.as_raw_fd())?;
                Ok((stdin, stdout))
            })();
        let (stdin, stdout) = match pipes {
            Ok(pipes) => pipes,
            Err(error) => {
                kill_group(&mut child);
                return Err(error);
            }
        };
        let mut stderr_thread = None;
        if let Some(stderr) = child.stderr.take() {
            let name = plugin.name.clone();
            let state_dir = state_dir.to_path_buf();
            let handle = std::thread::Builder::new()
                .name("enclave-plugin-stderr".to_string())
                .spawn(move || {
                    let mut reader = BufReader::new(stderr);
                    let mut line = Vec::new();
                    loop {
                        line.clear();
                        let read = reader
                            .by_ref()
                            .take(MAX_STDERR_LINE as u64)
                            .read_until(b'\n', &mut line)
                            .unwrap_or(0);
                        if read == 0 {
                            break;
                        }
                        let text = String::from_utf8_lossy(&line).trim_end().to_string();
                        let _ = super::logs::append(&state_dir, &name, &text);
                        tracing::warn!(plugin = %name, "plugin stderr: {text}");
                    }
                })
                .context("failed to start the plugin stderr reader")?;
            stderr_thread = Some(handle);
        }
        let mut process = Self {
            child,
            stdin,
            stdout,
            buffer: Vec::new(),
            finished: false,
            plugin: plugin.name.clone(),
            stderr_thread,
        };
        let hello = process.request(
            "plugin.hello",
            &serde_json::json!({
                "protocol": PLUGIN_PROTOCOL_VERSION,
                "kind": plugin.kind,
                "plugin": plugin.name,
                "providers": plugin.providers,
                "stores": plugin.stores,
                "sinks": plugin.sinks,
                "config_schema": plugin.config_schema,
                "hooks": plugin.hooks,
                "config": crate::plugin::config::config_for(state_dir, plugin),
            }),
            Duration::from_secs(plugin.timeout_secs.unwrap_or(10)),
        )?;
        let protocol = hello
            .pointer("/result/protocol")
            .and_then(serde_json::Value::as_u64);
        if protocol != Some(PLUGIN_PROTOCOL_VERSION) {
            process.kill();
            bail!(
                "plugin {} did not negotiate protocol {}",
                plugin.name,
                PLUGIN_PROTOCOL_VERSION
            );
        }
        Ok(process)
    }

    pub(crate) fn request(
        &mut self,
        method: &str,
        params: &serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value> {
        let deadline = Instant::now() + timeout;
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut request_bytes = serde_json::to_vec(&request)?;
        request_bytes.push(b'\n');
        if let Err(error) =
            write_all_deadline(&mut self.stdin, &request_bytes, deadline, &self.plugin)
        {
            self.kill();
            return Err(error.context(format!("plugin {} is unavailable", self.plugin)));
        }
        loop {
            if let Some(line) = self.take_line()? {
                let response: serde_json::Value = serde_json::from_slice(&line)
                    .with_context(|| format!("plugin {} returned invalid JSON", self.plugin))?;
                if response.get("id").and_then(serde_json::Value::as_u64) != Some(1) {
                    self.kill();
                    bail!("plugin {} answered a different request", self.plugin);
                }
                return Ok(response);
            }
            if crate::operation::cancellation_detected()
                || crate::operation::check_cancelled().is_err()
            {
                self.kill();
                return Err(crate::operation::cancelled_error());
            }
            if let Some(status) = self.child.try_wait()? {
                self.finished = true;
                bail!(
                    "plugin {} exited while handling a request ({status})",
                    self.plugin
                );
            }
            let now = Instant::now();
            if now >= deadline {
                self.kill();
                bail!(
                    "plugin {} exceeded its {}s timeout",
                    self.plugin,
                    timeout.as_secs()
                );
            }
            let wait = (deadline - now).min(POLL_INTERVAL);
            let _ = poll_readable(&[self.stdout.as_raw_fd()], wait)?;
            let mut chunk = [0_u8; 4096];
            match self.stdout.read(&mut chunk) {
                Ok(0) => {
                    self.kill();
                    bail!("plugin {} closed its output", self.plugin);
                }
                Ok(read) => {
                    if self.buffer.len().saturating_add(read) > MAX_RESPONSE_BYTES {
                        self.kill();
                        bail!(
                            "plugin {} response exceeds {MAX_RESPONSE_BYTES} bytes",
                            self.plugin
                        );
                    }
                    self.buffer.extend_from_slice(&chunk[..read]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    self.kill();
                    return Err(error).context("failed to read plugin output");
                }
            }
        }
    }

    pub(crate) fn exited(&mut self) -> Result<bool> {
        if self.finished {
            return Ok(true);
        }
        if self.child.try_wait()?.is_some() {
            self.finished = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// The child pid (its process-group id; plugins spawn as group leaders).
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn kill(&mut self) {
        if self.finished {
            return;
        }
        kill_group(&mut self.child);
        self.finished = true;
        // Join the stderr reader with a bound: a helper inheriting stderr
        // keeps the pipe (and the detached thread + fd) alive past the
        // kill otherwise. Detach after the grace instead of blocking.
        if let Some(handle) = self.stderr_thread.take() {
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            while !handle.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(handle);
        }
    }

    fn take_line(&mut self) -> Result<Option<Vec<u8>>> {
        while let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let line = self.buffer.drain(..=position).collect::<Vec<_>>();
            let line = line[..line.len() - 1].to_vec();
            if !line.is_empty() {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }
}

impl Drop for LongLivedProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

fn parse_response(plugin: &PluginView, stdout: &[u8]) -> Result<serde_json::Value> {
    let line = stdout
        .split(|byte| *byte == b'\n')
        .find(|line| !line.is_empty())
        .ok_or_else(|| unavailable(format!("plugin {} returned no response", plugin.name)))?;
    serde_json::from_slice(line).map_err(|error| {
        unavailable(format!(
            "plugin {} returned invalid JSON: {error}",
            plugin.name
        ))
    })
}

fn unavailable(message: String) -> anyhow::Error {
    crate::error::coded(crate::error::ErrorCode::PluginUnavailable, message)
}

fn set_nonblocking(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to make plugin pipe nonblocking");
    }
    Ok(())
}

fn poll_readable(fds: &[RawFd], timeout: Duration) -> Result<bool> {
    let mut descriptors = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect::<Vec<_>>();
    let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
    let result = unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, millis) };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error).context("plugin pipe poll failed");
    }
    Ok(result > 0
        && descriptors
            .iter()
            .any(|descriptor| descriptor.revents & (libc::POLLIN | libc::POLLHUP) != 0))
}

fn write_all_deadline(
    writer: &mut ChildStdin,
    bytes: &[u8],
    deadline: Instant,
    plugin: &str,
) -> Result<()> {
    let fd = writer.as_raw_fd();
    let mut written = 0;
    while written < bytes.len() {
        if crate::operation::cancellation_detected() || crate::operation::check_cancelled().is_err()
        {
            return Err(crate::operation::cancelled_error());
        }
        match writer.write(&bytes[written..]) {
            Ok(0) => bail!("plugin {plugin} closed its input"),
            Ok(count) => written += count,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error).context(format!("failed to write to plugin {plugin}")),
        }
        if written == bytes.len() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            bail!("plugin {plugin} did not read its request before the timeout");
        }
        poll_writable(fd, (deadline - now).min(POLL_INTERVAL))?;
    }
    Ok(())
}

fn poll_writable(fd: RawFd, timeout: Duration) -> Result<()> {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
    let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
    if result < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(error).context("plugin input poll failed");
    }
    Ok(())
}

fn drain(
    reader: &mut impl Read,
    output: &mut Vec<u8>,
    limit: usize,
    overflow_is_error: bool,
) -> Result<()> {
    let mut chunk = [0_u8; 4096];
    for _ in 0..64 {
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(read) => {
                let remaining = limit.saturating_sub(output.len());
                if read > remaining && overflow_is_error {
                    bail!("plugin output exceeds {limit} bytes");
                }
                output.extend_from_slice(&chunk[..read.min(remaining)]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error).context("failed to read plugin output"),
        }
    }
    Ok(())
}

/// Spawn with bounded retries on EAGAIN: on a busy host the per-uid task
/// limit (RLIMIT_NPROC enforced by the plugin sandbox itself) can refuse
/// a fork transiently while other tenants' processes churn. A few
/// escalating retries ride out the spike instead of failing the call.
fn spawn_with_retry(command: &mut Command) -> std::io::Result<Child> {
    let mut delay = Duration::from_millis(25);
    for _ in 0..5 {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(delay);
                delay *= 2;
            }
            Err(error) => return Err(error),
        }
    }
    command.spawn()
}

fn kill_group(child: &mut Child) {
    let pid = child.id() as i32;
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.wait();
}
