//! Daemon side of `enclave-netd`: spawn, supervise, consume records.
//!
//! One supervisor thread per daemon owns the child lifecycle: spawn, wait
//! for `Ready`, pump records into the decision store, and on exit back off
//! and respawn. `ensure_running` starts it lazily and blocks until the
//! first `Ready`, so callers never point a workspace at a resolver that is
//! not up yet. `shutdown` stops the child so no resolver is orphaned
//! holding the DNS port.

use std::io::BufReader;
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use enclave_netd::control::{
    connect, read_line, send_line, DaemonToNetd, NetdToDaemon, READY_TIMEOUT,
};

use super::decision_log;
use super::ipam::NETD_IP;
use crate::hostcmd::HostCommand;

const NETD_PORT: u16 = 53;
/// Override for the `enclave-netd` binary (tests, custom layouts).
const NETD_BINARY_ENV: &str = "ENCLAVE_NETD_BIN";
const NETD_BINARY_NAME: &str = "enclave-netd";
const ENSURE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_RETRY: Duration = Duration::from_millis(50);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(8);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// How to reach and launch one `netd` generation.
pub struct NetdOptions {
    pub binary: PathBuf,
    pub listen: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
    pub control: PathBuf,
}

struct SupervisorState {
    running: bool,
    ready: bool,
    shutdown: Arc<AtomicBool>,
    child: Option<Child>,
    control_write: Option<UnixStream>,
}

impl SupervisorState {
    fn new() -> Self {
        Self {
            running: false,
            ready: false,
            shutdown: Arc::new(AtomicBool::new(false)),
            child: None,
            control_write: None,
        }
    }
}

static STATE: OnceLock<Mutex<SupervisorState>> = OnceLock::new();

fn state() -> &'static Mutex<SupervisorState> {
    STATE.get_or_init(|| Mutex::new(SupervisorState::new()))
}

fn lock() -> std::sync::MutexGuard<'static, SupervisorState> {
    state().lock().unwrap_or_else(|error| error.into_inner())
}

/// Locate the `enclave-netd` binary: explicit override, beside the current
/// executable (including the `deps/` layout under `cargo test`), else PATH.
pub fn netd_binary() -> PathBuf {
    if let Some(path) = std::env::var_os(NETD_BINARY_ENV).map(PathBuf::from) {
        return path;
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(NETD_BINARY_NAME);
            if sibling.is_file() {
                return sibling;
            }
            if dir.file_name().is_some_and(|name| name == "deps") {
                if let Some(profile) = dir.parent() {
                    let candidate = profile.join(NETD_BINARY_NAME);
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
    }
    if let Some(found) = search_path(NETD_BINARY_NAME) {
        return found;
    }
    PathBuf::from(NETD_BINARY_NAME)
}

fn search_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

/// Upstream resolvers for `netd`: the host's, minus `netd` itself (a host
/// that resolves through the monitor address would otherwise loop).
fn netd_upstreams() -> Result<Vec<SocketAddr>> {
    let avoid = format!("{NETD_IP}:53")
        .parse::<SocketAddr>()
        .expect("netd addr");
    let upstreams: Vec<SocketAddr> = super::dns::resolver_ips()
        .into_iter()
        .map(|ip| SocketAddr::new(ip, NETD_PORT))
        .filter(|upstream| *upstream != avoid)
        .collect();
    if upstreams.is_empty() {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            "no upstream resolvers for enclave-netd (host resolv.conf is empty or loops back)",
        ));
    }
    Ok(upstreams)
}

/// Assign the resolver address to the bridge if it is not there yet.
fn ensure_netd_address() -> Result<()> {
    let output = HostCommand::new("ip")
        .args(["addr", "show", "dev", super::bridge::BRIDGE_NAME])
        .run()
        .context("failed to inspect bridge addresses")?;
    if output.stdout_text().contains(&format!("inet {NETD_IP}/")) {
        return Ok(());
    }
    if let Err(error) = HostCommand::new("ip")
        .args([
            "addr",
            "add",
            &format!("{NETD_IP}/32"),
            "dev",
            super::bridge::BRIDGE_NAME,
        ])
        .run_checked()
    {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkPolicyUnsupported,
            format!("failed to assign {NETD_IP} to the bridge: {error:#}"),
        ));
    }
    Ok(())
}

/// Start supervision with production defaults: the resolver address on the
/// bridge and the host's upstreams. Blocks until the first `Ready`.
pub fn ensure_running(state_dir: &Path) -> Result<()> {
    ensure_netd_address()?;
    let control = state_dir.join("network").join("netd.sock");
    ensure_running_with(
        state_dir,
        NetdOptions {
            binary: netd_binary(),
            listen: format!("{NETD_IP}:{NETD_PORT}").parse().expect("netd addr"),
            upstreams: netd_upstreams()?,
            control,
        },
    )
}

/// Start supervision with explicit options (tests drive loopback here).
/// Blocks until the first `Ready` or the timeout.
pub fn ensure_running_with(state_dir: &Path, options: NetdOptions) -> Result<()> {
    {
        let mut guard = lock();
        if guard.running {
            return Ok(());
        }
        if !options.binary.is_file() {
            bail!(
                "enclave-netd binary not found at {}",
                options.binary.display()
            );
        }
        guard.running = true;
        guard.ready = false;
        guard.shutdown = Arc::new(AtomicBool::new(false));
    }
    if let Some(parent) = options.control.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let state_dir = state_dir.to_path_buf();
    std::thread::Builder::new()
        .name("netd-supervisor".to_string())
        .spawn(move || supervise(state_dir, options))
        .context("failed to spawn netd supervisor")?;
    // The supervisor retries forever, so the timeout here is the failure
    // signal: no Ready in time means every generation failed fast.
    let deadline = Instant::now() + ENSURE_TIMEOUT;
    loop {
        if lock().ready {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("enclave-netd did not become ready within 15s; see daemon log");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Stop supervision and the child. Bounded by [`SHUTDOWN_GRACE`]; the
/// supervisor thread exits itself once the child is gone.
pub fn shutdown() {
    let child = lock().child.take();
    let mut control = lock().control_write.take();
    lock().shutdown.store(true, Ordering::Relaxed);
    if let Some(control) = control.as_mut() {
        let _ = send_line(control, &DaemonToNetd::Shutdown);
    }
    if let Some(mut child) = child {
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    tracing::warn!("enclave-netd ignored shutdown; killing");
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }
    lock().running = false;
}

fn supervise(state_dir: PathBuf, options: NetdOptions) {
    let shutdown = lock().shutdown.clone();
    let mut backoff = Duration::from_secs(1);
    while !shutdown.load(Ordering::Relaxed) {
        match run_generation(&state_dir, &options, &shutdown) {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(error) => {
                tracing::warn!("enclave-netd generation failed: {error:#}");
            }
        }
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
    lock().running = false;
}

/// One child from spawn to EOF. `Ok` means it lived and exited (or we are
/// shutting down); `Err` means it never got going.
fn run_generation(
    state_dir: &Path,
    options: &NetdOptions,
    shutdown: &Arc<AtomicBool>,
) -> Result<()> {
    let mut command = Command::new(&options.binary);
    command
        .arg("--listen")
        .arg(options.listen.to_string())
        .arg("--control")
        .arg(&options.control);
    for upstream in &options.upstreams {
        command.arg("--upstream").arg(upstream.to_string());
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let child = command
        .spawn()
        .with_context(|| format!("failed to spawn {}", options.binary.display()))?;
    lock().child = Some(child);
    let stream = connect_control(&options.control, shutdown)?;
    stream.set_read_timeout(Some(READY_TIMEOUT)).ok();
    let mut reader = BufReader::new(stream.try_clone().context("clone control")?);
    let first = read_line(&mut reader).context("read netd greeting")?;
    let ready = first
        .as_deref()
        .map(str::trim)
        .and_then(|line| serde_json::from_str::<NetdToDaemon>(line).ok());
    if !matches!(ready, Some(NetdToDaemon::Ready { .. })) {
        bail!("enclave-netd did not report ready (got {first:?})");
    }
    lock().ready = true;
    lock().control_write = stream.try_clone().ok();
    tracing::info!("enclave-netd is ready");
    pump(state_dir, &mut reader, shutdown);
    reap_child();
    Ok(())
}

/// Wait for `netd` to bind its control socket, then connect. Gives up on
/// shutdown so `shutdown()` never blocks behind a dead spawn.
fn connect_control(control: &Path, shutdown: &Arc<AtomicBool>) -> Result<UnixStream> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            bail!("shutdown while waiting for enclave-netd control socket");
        }
        match connect(control) {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() < deadline => std::thread::sleep(CONNECT_RETRY),
            Err(error) => return Err(error).context("connect to enclave-netd control"),
        }
    }
}

/// Consume records until EOF or shutdown. Runs on the supervisor thread;
/// one generation, one connection, no interleaving to get wrong.
fn pump(state_dir: &Path, reader: &mut BufReader<UnixStream>, shutdown: &Arc<AtomicBool>) {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        let line = match read_line(reader) {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(error) => {
                let kind = error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind);
                if matches!(
                    kind,
                    Some(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
                ) {
                    continue;
                }
                tracing::warn!("enclave-netd control read failed: {error:#}");
                return;
            }
        };
        match serde_json::from_str::<NetdToDaemon>(line.trim()) {
            Ok(NetdToDaemon::Record(record)) => {
                if let Err(error) = decision_log::ingest(state_dir, *record) {
                    tracing::warn!("decision log ingest failed: {error:#}");
                }
            }
            Ok(NetdToDaemon::Stats(stats)) => {
                tracing::info!(
                    queries = stats.queries,
                    forwarded = stats.forwarded,
                    malformed = stats.dropped_malformed,
                    upstream_errors = stats.upstream_errors,
                    records_dropped = stats.records_dropped,
                    "enclave-netd generation ended"
                );
            }
            Ok(NetdToDaemon::Ready { .. }) => {}
            Err(error) => tracing::warn!("bad netd control line: {error}"),
        }
    }
}

fn reap_child() {
    let mut guard = lock();
    guard.control_write = None;
    if let Some(mut child) = guard.child.take() {
        match child.try_wait() {
            Ok(Some(status)) => tracing::debug!("enclave-netd exited: {status}"),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/src/network/netd.rs"]
mod tests;
