//! Spawning the background daemon and waiting for it to answer.
//!
//! `daemon run` is a foreground process; `daemon start` is this module: it
//! re-executes the binary as a detached child with the log as its output, then
//! polls the socket until the child answers or the wait expires. Polling the
//! socket rather than waiting on the child is what makes the wait meaningful: the
//! process existing is not the same as the daemon being ready to serve, and the
//! child's own exit is checked separately so an early failure is reported as
//! such rather than as a timeout.
//!
//! The directories the daemon writes to are prepared first. A state directory
//! owned by a non-root user is taken over rather than refused, because the
//! daemon needs root and the alternative is an operator who cannot start it
//! without knowing why.

use std::env;
use std::fs;
use std::fs::OpenOptions;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::json;

use crate::cli::StartArgs;

/// Rotate the daemon log once it passes this size.
const MAX_DAEMON_LOG_BYTES: u64 = 10 * 1024 * 1024;

/// How often the wait re-checks whether the daemon answers.
const READY_POLL_INTERVAL: Duration = Duration::from_millis(100);

pub(super) fn start_daemon(socket: &Path, mut args: StartArgs) -> Result<()> {
    if args.launch.ephemeral && args.launch.state_dir == crate::paths::default_state_dir() {
        args.launch.state_dir =
            std::env::temp_dir().join(format!("enclave-ephemeral-{}", uuid::Uuid::new_v4()));
    }
    let client = enclave_client::Client::new(socket.to_path_buf());
    if client.get("/v1/daemon").is_ok() {
        if crate::commands::is_json() {
            return crate::commands::emit_json(json!({
                "state": "running",
                "socket": socket,
                "started": false,
            }));
        }
        println!("daemon already running on {}", socket.display());
        return Ok(());
    }

    prepare_service_dir(&args.launch.state_dir)?;
    if let Some(runtime_dir) = socket.parent() {
        prepare_service_dir(runtime_dir)?;
    }
    if let Some(pid_dir) = args.launch.pid_file.parent() {
        prepare_service_dir(pid_dir)?;
    }

    let exe = env::current_exe().context("failed to determine current executable path")?;
    let log_path = socket
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("daemon.log");
    rotate_daemon_log(&log_path, MAX_DAEMON_LOG_BYTES)?;
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("failed to open daemon log {}", log_path.display()))?;
    let log_file_err = log_file
        .try_clone()
        .with_context(|| format!("failed to clone daemon log {}", log_path.display()))?;
    let policy_args = daemon_policy_args(&args);
    let mut child = Command::new(exe)
        .arg("--socket")
        .arg(socket)
        .arg("daemon")
        .arg("run")
        .arg("--state-dir")
        .arg(args.launch.state_dir)
        .arg("--pid-file")
        .arg(args.launch.pid_file)
        .arg("--debootstrap-binary")
        .arg(args.launch.debootstrap_binary)
        .args(
            args.launch
                .workspace_apparmor_profile
                .as_ref()
                .map(|value| vec!["--workspace-apparmor-profile".to_string(), value.clone()])
                .unwrap_or_default(),
        )
        .args(policy_args)
        .args(tls_args(&args.launch.tls))
        .args(if args.launch.ephemeral {
            vec!["--ephemeral".to_string()]
        } else {
            Vec::new()
        })
        .args(
            args.launch
                .socket_group
                .as_ref()
                .map(|group| vec!["--socket-group".to_string(), group.clone()])
                .unwrap_or_default(),
        )
        .args(
            args.launch
                .workspace_selinux_label
                .as_ref()
                .map(|value| vec!["--workspace-selinux-label".to_string(), value.clone()])
                .unwrap_or_default(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_file_err))
        .spawn()
        .context("failed to start daemon process")?;

    let started_at = Instant::now();
    let timeout = Duration::from_secs(args.wait_secs);

    while started_at.elapsed() < timeout {
        if client.wait_ready(READY_POLL_INTERVAL).is_ok() {
            if crate::commands::is_json() {
                return crate::commands::emit_json(json!({
                    "state": "running",
                    "socket": socket,
                    "pid": child.id(),
                    "log": log_path,
                    "started": true,
                }));
            }
            println!(
                "daemon started (pid {}), logs: {}",
                child.id(),
                log_path.display()
            );
            return Ok(());
        }

        // A child that has already exited will never answer, so report why
        // instead of waiting out the whole timeout.
        if let Some(status) = child.try_wait()? {
            bail!("daemon exited early with status {status}");
        }
    }

    // Kill the still-starting child before reporting failure: leaving it
    // running lets it become ready right after an error that says it did
    // not, with a pid nobody was told about.
    let _ = child.kill();
    let _ = child.wait();
    bail!(
        "daemon did not become ready on {} within {}s; see {} (raise --wait-secs on slow hosts)",
        socket.display(),
        args.wait_secs,
        log_path.display(),
    )
}

/// Forward the daemon policy flags to the detached `daemon run` process.
fn tls_args(args: &crate::cli::TlsServerArgs) -> Vec<String> {
    let mut rendered = Vec::new();
    if let Some(value) = &args.tls_bind {
        rendered.extend(["--tls-bind".to_string(), value.clone()]);
    }
    if let Some(value) = &args.tls_cert {
        rendered.extend(["--tls-cert".to_string(), value.display().to_string()]);
    }
    if let Some(value) = &args.tls_key {
        rendered.extend(["--tls-key".to_string(), value.display().to_string()]);
    }
    if let Some(value) = &args.tls_client_ca {
        rendered.extend(["--tls-client-ca".to_string(), value.display().to_string()]);
    }
    for principal in &args.tls_principal {
        rendered.extend(["--tls-principal".to_string(), principal.clone()]);
    }
    rendered
}

fn daemon_policy_args(args: &StartArgs) -> Vec<String> {
    let mut rendered = vec![
        "--sweep-interval-secs".to_string(),
        args.launch.sweep_interval_secs.to_string(),
        "--task-count-threshold".to_string(),
        args.launch.task_count_threshold.to_string(),
        "--detached-process-threshold".to_string(),
        args.launch.detached_process_threshold.to_string(),
        "--audit-max-bytes".to_string(),
        args.launch.audit_max_bytes.to_string(),
        "--audit-retain-files".to_string(),
        args.launch.audit_retain_files.to_string(),
        "--snapshot-high-water-percent".to_string(),
        args.launch.snapshot_high_water_percent.to_string(),
    ];
    if let Some(value) = args.launch.idle_stop_after_secs {
        rendered.extend(["--idle-stop-after-secs".to_string(), value.to_string()]);
    }
    if let Some(value) = args.launch.destroy_after_secs {
        rendered.extend(["--destroy-after-secs".to_string(), value.to_string()]);
    }
    if let Some(value) = args.launch.default_workspace_cpu_percent {
        rendered.extend([
            "--default-workspace-cpu-percent".to_string(),
            value.to_string(),
        ]);
    }
    if let Some(value) = args.launch.default_workspace_max_processes {
        rendered.extend([
            "--default-workspace-max-processes".to_string(),
            value.to_string(),
        ]);
    }
    if let Some(value) = args.launch.max_running_workspaces {
        rendered.extend(["--max-running-workspaces".to_string(), value.to_string()]);
    }
    if !args.launch.sweep_enabled {
        rendered.extend(["--sweep-enabled".to_string(), "false".to_string()]);
    } else {
        rendered.extend(["--sweep-enabled".to_string(), "true".to_string()]);
    }
    if !args.launch.evict_idle {
        rendered.extend(["--evict-idle".to_string(), "false".to_string()]);
    } else {
        rendered.extend(["--evict-idle".to_string(), "true".to_string()]);
    }
    if args.launch.metrics_enabled {
        rendered.extend(["--metrics-enabled".to_string()]);
    }
    if args.launch.allow_host_local {
        rendered.extend(["--allow-host-local".to_string()]);
    }
    rendered
}

/// Create a directory the daemon will write to, taking it over if needed.
fn prepare_service_dir(path: &Path) -> Result<()> {
    if path.exists() {
        repair_root_owned_dir(path)?;
    }
    crate::fsutil::ensure_secure_dir(path)
}

/// Give a directory to root when it exists and belongs to someone else.
///
/// A daemon that cannot write its own state directory is useless, and the fix is
/// unambiguous: the daemon runs as root, so root has to own the directory. The
/// check refuses anything that is not a real directory, so a symlink is never
/// followed into an unrelated path.
fn repair_root_owned_dir(path: &Path) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("failed to stat {}", path.display()))?;
    if metadata.uid() == 0 || !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Ok(());
    }

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path contains interior NUL: {}", path.display()))?;
    let chown_rc = unsafe { libc::chown(c_path.as_ptr(), 0, 0) };
    if chown_rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to take ownership of {}", path.display()));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to tighten permissions on {}", path.display()))?;
    Ok(())
}

/// Rotate the daemon log to a single `.log.1` when it outgrows its budget.
///
/// One generation is enough: the log is diagnostic, and keeping more would cost
/// disk on a host that already has plenty of state to track.
fn rotate_daemon_log(log_path: &Path, max_bytes: u64) -> Result<()> {
    if !log_path.exists() {
        return Ok(());
    }
    let size = fs::metadata(log_path)
        .with_context(|| format!("failed to stat daemon log {}", log_path.display()))?
        .len();
    if size < max_bytes {
        return Ok(());
    }

    let rotated_path = log_path.with_extension("log.1");
    if rotated_path.exists() {
        fs::remove_file(&rotated_path)
            .with_context(|| format!("failed to remove {}", rotated_path.display()))?;
    }
    fs::rename(log_path, &rotated_path).with_context(|| {
        format!(
            "failed to rotate daemon log {} -> {}",
            log_path.display(),
            rotated_path.display()
        )
    })?;
    Ok(())
}
