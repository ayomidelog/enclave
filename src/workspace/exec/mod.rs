//! Running commands inside a workspace.
//!
//! A command is executed by a helper that enters the workspace's namespaces, so
//! the module is split by how the helper is driven: the daemon-side entry point
//! resolves the workspace, runs the command, and records it; the arguments module
//! builds the helper's argument lists; and the detached module launches a
//! long-running command without keeping the request open. The credentials module
//! is what a command is given before it runs and what is taken back out of what
//! it wrote.

mod args;
mod credentials;
mod detached;
mod pty;
mod streaming;

use serde_json::Value;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Stdio};

use anyhow::{anyhow, bail, Context, Result};

use crate::registry::with_registry;
use crate::sandbox::resolve_sandbox_id;
use crate::workspace::sanitize_workspace_cwd;

use super::control::resolve_workspace_id;
use super::logs;
use super::session;
use super::types::{WorkspaceExecResult, WorkspaceMetadata};

#[cfg(test)]
pub(crate) use args::runtime_exec_command_args;
#[cfg(test)]
pub(crate) use args::workspace_file_receive_args;
pub(crate) use credentials::{stream_secrets, RotatingScrubber};
pub(crate) use detached::spawn_workspace_command_detached;
pub(crate) use pty::{attach_slave, resize as resize_pty};
pub(crate) use streaming::{cancel_group, spawn as spawn_streaming, StreamInput, StreamingOptions};

pub(crate) fn parse_exec_env(params: &Value) -> Result<Vec<(String, String)>> {
    let invalid =
        |message: String| crate::error::coded(crate::error::ErrorCode::InvalidRequest, message);
    let Some(value) = params.get("env") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let object = value
        .as_object()
        .ok_or_else(|| invalid("env must be an object of string values".to_string()))?;
    if object.len() > 64 {
        return Err(invalid("env may contain at most 64 entries".to_string()));
    }
    let mut env = Vec::with_capacity(object.len());
    let mut total = 0usize;
    for (name, value) in object {
        let value = value
            .as_str()
            .ok_or_else(|| invalid(format!("environment value for {name} must be a string")))?;
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return Err(invalid(
                "environment variable names must not be empty".to_string(),
            ));
        };
        if !(first.is_ascii_alphabetic() || first == '_')
            || !chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            return Err(invalid(format!(
                "invalid environment variable name '{name}'"
            )));
        }
        if name.contains('\0') || value.contains('\0') {
            return Err(invalid(
                "environment entries must not contain NUL bytes".to_string(),
            ));
        }
        total = total.saturating_add(name.len()).saturating_add(value.len());
        if total > 16 * 1024 {
            return Err(invalid("environment entries exceed 16 KiB".to_string()));
        }
        env.push((name.clone(), value.to_string()));
    }
    Ok(env)
}

pub(crate) fn parse_exec_secrets(params: &Value) -> Result<Vec<super::WorkspaceExecSecret>> {
    let Some(value) = params.get("secrets") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("secrets must be an array"))?;
    if items.len() > 32 {
        bail!("at most 32 per-command secrets may be requested");
    }
    items
        .iter()
        .map(|item| {
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("each secret requires a string 'name'"))?;
            let source = item
                .get("source")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("each secret requires a string 'source'"))?;
            Ok(super::WorkspaceExecSecret {
                name: name.to_string(),
                source: source.to_string(),
            })
        })
        .collect()
}

/// One credential a caller asks for on a single command.
///
/// `name` is the environment variable the command sees, while `source` names the
/// stored credential (`provider:<name>` or `env:<name>`). The value is resolved
/// when the command runs, so a rotated token is used without restarting the
/// workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceExecSecret {
    pub name: String,
    pub source: String,
}

/// What a caller can ask of an exec.
#[derive(Debug)]
pub struct WorkspaceExecOptions {
    /// Replace injected token values in the captured output.
    ///
    /// On by default: the workspace is entitled to its token, and the output of
    /// a command travels further than the workspace does.
    pub scrub: bool,
    /// How long this command keeps its workspace alive without another request.
    pub ttl_secs: Option<u64>,
    /// The client connection that owns this command, when it came from the daemon.
    ///
    /// A disconnect cancels the command. A direct library caller has no socket and
    /// is bounded only by the helper response deadline.
    pub client_stream: Option<UnixStream>,
    /// Bytes delivered to the command's standard input.
    pub stdin: Option<Vec<u8>>,
    /// Credentials resolved for this command only.
    pub secrets: Vec<WorkspaceExecSecret>,
    /// Additional environment variables for this command.
    pub env: Vec<(String, String)>,
}

impl Default for WorkspaceExecOptions {
    fn default() -> Self {
        Self {
            scrub: true,
            ttl_secs: None,
            client_stream: None,
            stdin: None,
            secrets: Vec::new(),
            env: Vec::new(),
        }
    }
}

pub fn exec_workspace_command(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    cwd: &str,
    command: &[String],
) -> Result<WorkspaceExecResult> {
    exec_workspace_command_with_options(
        state_dir,
        sandbox_selector,
        workspace_selector,
        cwd,
        command,
        WorkspaceExecOptions::default(),
    )
}

pub fn exec_workspace_command_with_options(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    cwd: &str,
    command: &[String],
    mut options: WorkspaceExecOptions,
) -> Result<WorkspaceExecResult> {
    if command.is_empty() {
        bail!("workspace exec requires a command");
    }

    let workspace = with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        let workspace_id = resolve_workspace_id(sandbox, workspace_selector)?;
        let workspace = sandbox
            .workspaces
            .get(&workspace_id)
            .ok_or_else(|| {
                anyhow!(
                    "workspace '{}' not found in sandbox '{}'",
                    workspace_id,
                    sandbox_id
                )
            })?
            .clone();
        Ok(workspace)
    })?;

    if !workspace.status.is_running() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "workspace '{}' is {}; start workspace first",
                workspace.id,
                workspace.status.as_str()
            ),
        ));
    }

    let effective_cwd = sanitize_workspace_cwd(cwd);
    // Explicit proxy variables ride along when the workspace policy
    // enables the mode; caller-provided values win per name.
    for (key, value) in crate::network::policy_doc::explicit_proxy_env(std::path::Path::new(
        &workspace.workspace_path,
    )) {
        if !options.env.iter().any(|(existing, _)| existing == &key) {
            options.env.push((key, value));
        }
    }
    // Attached workspaces trust their project CA through the injected
    // bundle file; caller-provided values win per name, as above.
    for (key, value) in
        crate::network::ca::exec_env(std::path::Path::new(&workspace.workspace_path))
    {
        if !options.env.iter().any(|(existing, _)| existing == &key) {
            options.env.push((key, value));
        }
    }
    let runtime_pid = credentials::running_runtime_pid(&workspace)?;
    // The credentials are resolved and rewritten before the command runs, not
    // only when the workspace started. A workspace outlives the credential it was
    // given: a token can be re-stored or revoked while it is running, and the
    // wrapper inside it re-reads its auth and env files for every command, so
    // rewriting them here is what makes a revocation take effect on the next
    // command instead of the next restart. What is returned is what the command
    // was actually given, which is what the scrubber and the audit act on.
    let mut injected = credentials::refresh(state_dir, &workspace, runtime_pid)?;
    let exec_secrets = credentials::resolve_exec_secrets(state_dir, &workspace, &options.secrets)?;
    for secret in &exec_secrets {
        if !injected
            .iter()
            .any(|existing| existing.token == secret.token)
        {
            injected.push(secret.clone());
        }
    }

    let scrub = credentials::scrub_set(&injected, &options.env, options.stdin.as_deref());
    let logged_command: Vec<String> = command
        .iter()
        .map(|arg| credentials::redact(&scrub, arg))
        .collect();
    let mut job = crate::workspace::JobRecord::new(
        &workspace.sandbox_id,
        &workspace.id,
        crate::workspace::JobMode::Foreground,
        &logged_command,
    );
    job.ttl_secs = options.ttl_secs;
    // The job identity is the helper process, not the workspace runtime. The
    // runtime outlives the command, so recording it would make an ended job look
    // alive for as long as the workspace stayed up.
    crate::workspace::jobs::persist(state_dir, &job)?;
    crate::workspace::touch_activity(
        state_dir,
        &workspace.sandbox_id,
        &workspace.id,
        crate::workspace::ActivityKind::Process,
    )?;

    let output = match crate::workspace::with_workspace_storage_mounted(&workspace, || {
        session::execute_persistent_command(
            &workspace,
            &effective_cwd,
            command,
            options.client_stream.as_ref(),
            options.stdin.as_deref(),
            &exec_secrets,
            &options.env,
        )
    }) {
        Ok(output) => output,
        Err(error) => {
            // A command that fails before the helper can return an exit status
            // is still a finished job. Leaving the durable record `running`
            // would make the next sweep and `workspace jobs` lie about work that
            // no longer exists.
            job.status = crate::workspace::JobStatus::Failed;
            job.error = Some(format!("{error:#}"));
            job.finished_at = Some(crate::workspace::activity_now());
            crate::workspace::jobs::persist(state_dir, &job)?;
            let _ = crate::workspace::touch_activity(
                state_dir,
                &workspace.sandbox_id,
                &workspace.id,
                crate::workspace::ActivityKind::Process,
            );
            return Err(error);
        }
    };
    job.pid = output.helper_pid;
    job.starttime_ticks = output
        .helper_pid
        .and_then(|pid| session::process_starttime_ticks(pid).ok());
    // The persistent helper is the leader of the command's process group. Use
    // its verified host identity rather than a pid read inside the workspace's
    // PID namespace, which is not a host process-group id.
    job.process_group = output.helper_pid.and_then(|pid| {
        session::process_group_id(pid)
            .ok()
            .filter(|pgid| *pgid == pid as i32)
    });
    job.status = if output.exit_code == 0 {
        crate::workspace::JobStatus::Exited
    } else {
        crate::workspace::JobStatus::Failed
    };
    job.exit_code = Some(output.exit_code);
    job.finished_at = Some(crate::workspace::activity_now());
    crate::workspace::jobs::persist(state_dir, &job)?;
    crate::workspace::touch_activity(
        state_dir,
        &workspace.sandbox_id,
        &workspace.id,
        crate::workspace::ActivityKind::Process,
    )?;

    let exit_code = output.exit_code;
    let mut stdout = output.stdout;
    let mut stderr = output.stderr;

    // The log always gets the scrubbed copy, whatever the caller asked for. A caller
    // may ask to see the output exactly as the command wrote it, and `--no-scrub`
    // exists for that, but a token written into the workspace's runtime log would
    // outlive the command and sit on disk in a file nothing scrubs later. The two are
    // therefore decided separately: the caller's copy follows the flag, the log's copy
    // never does.
    let logged_stdout = credentials::redact(&scrub, &stdout);
    let logged_stderr = credentials::redact(&scrub, &stderr);
    if options.scrub {
        let output_scrub = credentials::output_scrub_set(&injected);
        stdout = credentials::redact(&output_scrub, &stdout);
        stderr = credentials::redact(&output_scrub, &stderr);
    }
    credentials::record_injection(state_dir, &workspace, &injected);

    let (mount_ns, pid_ns) = session::read_namespace_refs(runtime_pid)
        .unwrap_or_else(|_| ("unknown".to_string(), "unknown".to_string()));
    if let Err(err) = logs::append_workspace_command_log(
        &workspace,
        &effective_cwd,
        &logged_command,
        exit_code,
        &logged_stdout,
        &logged_stderr,
    ) {
        tracing::warn!(
            "failed to append command log for workspace {}: {err:#}",
            workspace.id
        );
    }

    Ok(WorkspaceExecResult {
        job_id: Some(job.id),
        exit_code,
        signal: output.signal,
        stdout,
        stderr,
        mount_ns,
        pid_ns,
        background_job_id: None,
    })
}

pub(crate) fn spawn_workspace_command(
    workspace: &WorkspaceMetadata,
    cwd: &str,
    command: &[String],
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> Result<Child> {
    spawn_workspace_command_with_group(workspace, cwd, command, stdin, stdout, stderr, false)
}

/// Spawn a command helper and make it the leader of a new process group.
///
/// A detached job needs a process-group identity the daemon can signal. The
/// helper is the process the daemon owns; putting it in a new group before exec
/// means its command descendants inherit that group even though the command runs
/// in a different PID namespace.
pub(crate) fn spawn_workspace_command_in_group(
    workspace: &WorkspaceMetadata,
    cwd: &str,
    command: &[String],
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
) -> Result<Child> {
    spawn_workspace_command_with_group(workspace, cwd, command, stdin, stdout, stderr, true)
}

fn spawn_workspace_command_with_group(
    workspace: &WorkspaceMetadata,
    cwd: &str,
    command: &[String],
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
    new_process_group: bool,
) -> Result<Child> {
    if command.is_empty() {
        bail!("workspace command helper requires a command");
    }
    if !workspace.status.is_running() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "workspace '{}' is {}; start workspace first",
                workspace.id,
                workspace.status.as_str()
            ),
        ));
    }
    let runtime_pid = workspace.runtime_pid.ok_or_else(|| {
        anyhow!(
            "workspace '{}' has no runtime pid; restart workspace",
            workspace.id
        )
    })?;
    if !session::process_matches(runtime_pid, workspace.runtime_starttime_ticks) {
        bail!(
            "workspace '{}' runtime pid {} is not alive; restart workspace",
            workspace.id,
            runtime_pid
        );
    }
    let runtime_starttime_ticks = workspace.runtime_starttime_ticks.ok_or_else(|| {
        anyhow!(
            "workspace '{}' has no runtime starttime; restart workspace",
            workspace.id
        )
    })?;
    let current_exe = crate::workspace::session::resolve_session_helper_source();
    let namespace_fds =
        crate::workspace::session::duplicate_for_child(runtime_pid, runtime_starttime_ticks)?;
    let fds = crate::workspace::session::raw_fds(&namespace_fds);
    crate::perf::record_process_spawn();
    let mut process = std::process::Command::new(&current_exe);
    process.args(args::runtime_exec_command_args_with_fds(
        runtime_pid,
        runtime_starttime_ticks,
        workspace,
        cwd,
        command,
        new_process_group,
        fds,
    ));
    process.stdin(stdin).stdout(stdout).stderr(stderr);
    if new_process_group {
        // SAFETY: `setpgid` is async-signal-safe, which is the contract for a
        // closure run between fork and exec. A failure is returned through the
        // spawn result rather than ignored.
        unsafe {
            process.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }
    process
        .spawn()
        .context("failed to execute workspace command via internal helper")
}

pub(crate) fn spawn_workspace_file_receiver(
    workspace: &WorkspaceMetadata,
    target: &str,
    stdin: Stdio,
    stderr: Stdio,
) -> Result<Child> {
    let runtime_pid = workspace.runtime_pid.ok_or_else(|| {
        anyhow!(
            "workspace '{}' has no runtime pid; restart workspace",
            workspace.id
        )
    })?;
    let runtime_starttime_ticks = workspace.runtime_starttime_ticks.ok_or_else(|| {
        anyhow!(
            "workspace '{}' has no runtime starttime; restart workspace",
            workspace.id
        )
    })?;
    if !session::process_matches(runtime_pid, Some(runtime_starttime_ticks)) {
        bail!("workspace '{}' runtime pid is not alive", workspace.id);
    }
    let current_exe = crate::workspace::session::resolve_session_helper_source();
    let namespace_fds =
        crate::workspace::session::duplicate_for_child(runtime_pid, runtime_starttime_ticks)?;
    let fds = crate::workspace::session::raw_fds(&namespace_fds);
    crate::perf::record_process_spawn();
    let args = args::workspace_file_receive_args(
        runtime_pid,
        runtime_starttime_ticks,
        target,
        super::existing_workspace_cgroup_path(&workspace.sandbox_id, &workspace.id).as_deref(),
        fds,
    );
    std::process::Command::new(current_exe)
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .context("failed to execute workspace file receiver")
}

#[cfg(test)]
#[path = "../../../tests/src/workspace/exec.rs"]
mod tests;
