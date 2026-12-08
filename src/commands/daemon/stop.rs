//! Stopping the daemon, with an escalation ladder past a stuck one.
//!
//! `stop` asks a running daemon to shut down and then waits until it has
//! actually exited, so the command means what it says. When the daemon
//! does not exit in time, plain `stop` names the survivor and points at
//! `--force` instead of pretending; `--force` escalates to SIGTERM and
//! then SIGKILL. Signals only ever go to a process verified (and
//! re-verified just before each signal) to be this daemon, so pid reuse
//! can at worst abort the escalation, never kill a stranger.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::json;

use super::send;

/// How often the exit wait re-checks.
const EXIT_POLL: Duration = Duration::from_millis(250);
/// Margin past the daemon's own stop budget before giving up the wait.
const EXIT_MARGIN: Duration = Duration::from_secs(5);
/// How long a responsive check may take before the daemon counts as wedged.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Grace after SIGTERM before SIGKILL, and after SIGKILL before giving up.
const TERM_GRACE: Duration = Duration::from_secs(5);
const KILL_GRACE: Duration = Duration::from_secs(2);

pub(crate) fn run_stop(socket: &Path, force: bool) -> Result<()> {
    if remote_daemon() {
        return run_remote_stop(socket, force);
    }
    // Every pid here is proven to belong to this socket (or its sibling
    // pid file), so every one of them is safe to signal.
    let pid = resolve_daemon_pid(socket);
    // Captured once at resolve time: terminate() re-verifies this exact
    // string before every signal (same identity wait_gone compares).
    let expected_identity = pid.and_then(process_identity);
    match probe(socket) {
        Liveness::Dead => match pid {
            None => return report("not_running", false, "daemon is not running"),
            Some(pid) => {
                // The socket is dead but the process lives: a crash remnant, a
                // daemon mid-startup, or one still tearing down. Wait briefly
                // for a teardown in flight before calling it stuck.
                if wait_gone(socket, Some(pid), deadline(EXIT_MARGIN)) {
                    return report("stopped", false, "daemon stopped");
                }
                if !force {
                    bail!(
                        "daemon socket is gone but pid {pid} is still alive; retry with --force to terminate it"
                    );
                }
                return terminate(
                    socket,
                    pid,
                    "socket was already gone",
                    expected_identity.as_deref(),
                );
            }
        },
        Liveness::Unknown if force => {
            // Wedged: asking over the socket would block out the send timeout,
            // so go straight to signals.
            let pid = pid.with_context(|| {
                "daemon is not responding and no pid could be proven; kill it manually"
            })?;
            return terminate(
                socket,
                pid,
                "daemon was not responding to requests",
                expected_identity.as_deref(),
            );
        }
        _ => {}
    }
    match send(socket, "shutdown", json!({})) {
        Ok(_) => {}
        Err(err) if crate::client::is_daemon_unreachable(&err) => {}
        Err(err) => {
            if !force {
                return Err(err);
            }
            let pid = pid.with_context(|| {
                format!("shutdown request failed ({err:#}) and no pid could be proven; kill the daemon manually")
            })?;
            return terminate(
                socket,
                pid,
                "shutdown request failed",
                expected_identity.as_deref(),
            );
        }
    }
    let budget = crate::daemon::shutdown::stop_budget() + EXIT_MARGIN;
    if wait_gone(socket, pid, deadline(budget)) {
        return report("stopped", false, "daemon stopped");
    }
    if force {
        return match pid {
            Some(pid) => terminate(
                socket,
                pid,
                "daemon did not exit in time",
                expected_identity.as_deref(),
            ),
            None => bail!(
                "daemon did not exit within {}s and no pid could be proven; kill it manually",
                budget.as_secs(),
            ),
        };
    }
    match pid {
        Some(pid) => bail!(
            "daemon (pid {pid}) did not exit within {}s; retry with --force to terminate it",
            budget.as_secs(),
        ),
        None => bail!(
            "daemon did not exit within {}s and no pid could be determined; kill it manually",
            budget.as_secs(),
        ),
    }
}

/// A remote daemon has no local process to wait on or signal: ask once.
fn run_remote_stop(socket: &Path, force: bool) -> Result<()> {
    if force {
        bail!("--force cannot terminate a remote daemon; stop it where it runs");
    }
    match send(socket, "shutdown", json!({})) {
        Ok(_) => report("stopping", false, "daemon stop signal sent"),
        Err(err) if crate::client::is_daemon_unreachable(&err) => {
            report("not_running", false, "daemon is not running")
        }
        Err(err) => Err(err),
    }
}

fn report(state: &str, forced: bool, message: &str) -> Result<()> {
    if crate::commands::is_json() {
        return crate::commands::emit_json(json!({ "state": state, "forced": forced }));
    }
    println!("{message}");
    Ok(())
}

fn remote_daemon() -> bool {
    for var in ["ENCLAVE_TLS_ADDRESS", "ENCLAVE_SSH"] {
        if std::env::var(var).is_ok_and(|value| !value.is_empty()) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Liveness {
    /// Answered (including error replies and drain rejections).
    Alive,
    /// Nothing listening: connection refused or socket missing.
    Dead,
    /// Connected but never answered: wedged, or healthy but slower than
    /// the probe. Treated as alive everywhere except the `--force`
    /// shortcut, which exists precisely for the wedged case.
    Unknown,
}

/// One cheap request with a short timeout. This must stay fast: it runs
/// inside the exit-wait poll loop, where the full-timeout `send` would
/// turn every iteration into minutes against a wedged daemon.
fn probe(socket: &Path) -> Liveness {
    probe_with_timeout(socket, PROBE_TIMEOUT)
}

fn probe_with_timeout(socket: &Path, timeout: Duration) -> Liveness {
    let mut config = enclave_client::ClientConfig::new(socket.to_path_buf());
    config.read_timeout = timeout;
    let client = enclave_client::Client::with_config(config);
    match client.get("/v1/daemon") {
        Ok(_) => Liveness::Alive,
        Err(error) if error.is_unreachable() => Liveness::Dead,
        Err(_) => Liveness::Unknown,
    }
}

/// The daemon's pid, proven to belong to this socket.
///
/// The socket listener wins (it survives custom pid-file layouts); then the
/// pid file next to the socket. The default pid file is deliberately never
/// consulted for a custom socket: it may belong to a different daemon, and
/// pointing at (let alone signalling) another daemon's pid is worse than
/// reporting that no pid could be proven.
fn resolve_daemon_pid(socket: &Path) -> Option<u32> {
    if let Some(pid) = socket_listener_pid(socket) {
        return Some(pid);
    }
    let path = socket.parent()?.join("manager.pid");
    let text = std::fs::read_to_string(&path).ok()?;
    let pid = parse_pid(&text)?;
    process_identity(pid).filter(|identity| looks_like_enclave(identity))?;
    Some(pid)
}

fn parse_pid(text: &str) -> Option<u32> {
    match text.trim().parse::<u32>() {
        Ok(0) | Err(_) => None,
        Ok(pid) => Some(pid),
    }
}

/// The process's command line with NULs folded, or `None` when it is gone.
fn process_identity(pid: u32) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&bytes)
            .replace('\0', " ")
            .trim()
            .to_string(),
    )
}

fn looks_like_enclave(cmdline: &str) -> bool {
    cmdline.split_whitespace().next().is_some_and(|argv0| {
        argv0
            .split('/')
            .next_back()
            .unwrap_or("")
            .contains("enclave")
    })
}

/// The verified enclave process listening on the socket, if any.
fn socket_listener_pid(socket: &Path) -> Option<u32> {
    socket_holder_pids(socket)
        .into_iter()
        .find(|pid| process_identity(*pid).is_some_and(|id| looks_like_enclave(&id)))
}

/// Every pid holding the socket's inode, lowest first.
fn socket_holder_pids(socket: &Path) -> Vec<u32> {
    let mut found = Vec::new();
    // The pathname's own stat gives the filesystem inode, not the socket's:
    // the socket inode comes from /proc/net/unix.
    let Some(ino) = socket_inode(socket) else {
        return found;
    };
    let tag = format!("socket:[{ino}]");
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return found;
    };
    for proc in procs.flatten() {
        let Ok(pid) = proc.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(proc.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path()).is_ok_and(|target| target.to_string_lossy() == tag) {
                found.push(pid);
                break;
            }
        }
    }
    found.sort_unstable();
    found
}

/// The socket inode for a bound pathname, from `/proc/net/unix`.
fn socket_inode(socket: &Path) -> Option<u64> {
    let table = std::fs::read_to_string("/proc/net/unix").ok()?;
    let want = socket.to_string_lossy();
    for line in table.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _ = fields.by_ref().take(6).count();
        let (Some(ino), Some(path)) = (fields.next(), fields.next()) else {
            continue;
        };
        if path == want {
            return ino.parse().ok();
        }
    }
    None
}

/// True once the socket is dead and the pid is gone or no longer this daemon.
/// An identity change means the original exited and the pid was reused: that
/// also counts as gone, and callers must not signal the stranger.
fn wait_gone(socket: &Path, pid: Option<u32>, deadline: Instant) -> bool {
    let identity = pid.and_then(process_identity);
    let gone = || matches!(probe(socket), Liveness::Dead) && pid_gone(pid, identity.as_deref());
    loop {
        if gone() {
            return true;
        }
        if Instant::now() >= deadline {
            return gone();
        }
        std::thread::sleep(EXIT_POLL);
    }
}

fn pid_gone(pid: Option<u32>, identity: Option<&str>) -> bool {
    match (pid, identity) {
        (None, _) => true,
        (Some(pid), expected) => match process_identity(pid) {
            None => true,
            Some(current) => expected.is_some_and(|want| current != want),
        },
    }
}

fn deadline(after: Duration) -> Instant {
    Instant::now() + after
}

fn terminate(socket: &Path, pid: u32, why: &str, expected_identity: Option<&str>) -> Result<()> {
    for (signal, name, grace) in [
        (libc::SIGTERM, "SIGTERM", TERM_GRACE),
        (libc::SIGKILL, "SIGKILL", KILL_GRACE),
    ] {
        // Re-verify the EXACT identity captured at resolve time (the same
        // string wait_gone compares) immediately before each signal:
        // looks_like_enclave alone would still signal a different enclave
        // process that recycled the pid.
        let identity = process_identity(pid);
        match identity {
            None => return report("stopped", true, &format!("daemon exited ({why})")),
            Some(current)
                if expected_identity.is_some_and(|expected| current != expected)
                    || !looks_like_enclave(&current) =>
            {
                return report(
                    "stopped",
                    true,
                    &format!(
                    "daemon exited ({why}); pid {pid} now belongs to something else, left alone"
                ),
                )
            }
            _ => {}
        }
        // SAFETY: kill with a valid pid and signal has no other preconditions.
        let status = unsafe { libc::kill(pid as i32, signal) };
        if status != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return report("stopped", true, &format!("daemon exited ({why})"));
            }
            bail!("failed to send {name} to pid {pid}: {error}");
        }
        if wait_gone(socket, Some(pid), deadline(grace)) {
            return report(
                "stopped",
                true,
                &format!("daemon force-stopped with {name} ({why})"),
            );
        }
    }
    bail!(
        "pid {pid} survived SIGKILL; stop it manually (as root, check for uninterruptible sleep)"
    );
}

#[cfg(test)]
#[path = "../../../tests/src/commands/daemon_stop.rs"]
mod tests;
