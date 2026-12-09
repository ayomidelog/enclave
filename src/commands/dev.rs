use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use serde_json::json;

use crate::cli::{DevArgs, UpArgs};
use crate::enclavefile;
use crate::workspace::WorkspaceLogsResult;

use super::{daemon, emit_json, enclavefile::run_up_at, is_json, send};

const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(500);
const RECONCILE_DEBOUNCE: Duration = Duration::from_millis(300);
const LOG_POLL_INTERVAL: Duration = Duration::from_millis(500);
const LOG_POLL_MAX_INTERVAL: Duration = Duration::from_secs(2);
const LOG_ERROR_RETRY_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) fn run_dev(socket: &Path, args: DevArgs) -> Result<()> {
    let ef_path = resolve_enclavefile_path(args.file.as_deref())?;
    daemon::ensure_daemon_running(socket)?;
    reconcile(socket, &ef_path)?;
    if !is_json() {
        println!("watching {} (Ctrl-C to stop)", ef_path.display());
    }
    let (tx, rx) = mpsc::channel::<DevLogChunk>();
    let mut targets = Vec::new();
    let mut workers = LogWorkers::stopped();
    if !args.no_follow {
        targets = current_targets(&ef_path);
        workers = spawn_log_workers(socket, &targets, &tx);
    }
    let mut debouncer = ChangeDebouncer::new(RECONCILE_DEBOUNCE);
    let mut last = snapshot_now(&ef_path, args.templates_dir.as_deref());
    loop {
        match rx.recv_timeout(WATCH_POLL_INTERVAL) {
            Ok(chunk) => print_chunk(&chunk)?,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        let current = snapshot_now(&ef_path, args.templates_dir.as_deref());
        debouncer.note(current != last, Instant::now());
        last = current;
        if !debouncer.due(Instant::now()) {
            continue;
        }
        debouncer.reset();
        if !is_json() {
            println!("change detected; reconciling...");
        }
        match reconcile(socket, &ef_path) {
            Ok(()) => {
                let next = current_targets(&ef_path);
                if next != targets {
                    workers.shutdown();
                    workers = spawn_log_workers(socket, &next, &tx);
                    targets = next;
                }
            }
            Err(error) => {
                eprintln!("enclave dev: reconcile failed: {error:#}");
            }
        }
        last = snapshot_now(&ef_path, args.templates_dir.as_deref());
    }
    workers.shutdown();
    Ok(())
}

fn resolve_enclavefile_path(file: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = file {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().context("failed to determine current directory")?;
    enclavefile::find_enclavefile(&cwd).ok_or_else(|| {
        anyhow::anyhow!(
            "no Enclavefile found in {}. Run `enclave init` to create one.",
            cwd.display()
        )
    })
}

fn reconcile(socket: &Path, ef_path: &Path) -> Result<()> {
    run_up_at(
        socket,
        ef_path,
        UpArgs {
            rebuild: false,
            cache_setup: false,
            sandbox_only: false,
            workspaces: None,
            no_start_workspaces: false,
        },
    )
}

fn current_targets(ef_path: &Path) -> Vec<(String, String)> {
    enclavefile::load_enclavefile(ef_path)
        .map(|ef| {
            ef.workspace
                .values()
                .map(|workspace| (ef.sandbox.name.clone(), workspace.name.clone()))
                .collect()
        })
        .unwrap_or_default()
}

struct DevLogChunk {
    sandbox: String,
    workspace: String,
    lines: Vec<String>,
}

fn print_chunk(chunk: &DevLogChunk) -> Result<()> {
    if is_json() {
        for line in &chunk.lines {
            emit_json(json!({
                "sandbox": chunk.sandbox,
                "workspace": chunk.workspace,
                "line": line,
            }))?;
        }
        return Ok(());
    }
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in prefixed_lines(&chunk.sandbox, &chunk.workspace, &chunk.lines) {
        writeln!(out, "{line}")?;
    }
    out.flush()?;
    Ok(())
}

fn prefixed_lines(sandbox: &str, workspace: &str, lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .map(|line| format!("[{sandbox}/{workspace}] {line}"))
        .collect()
}

struct LogWorkers {
    stop: Arc<AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
}

impl LogWorkers {
    fn stopped() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(true)),
            handles: Vec::new(),
        }
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

fn spawn_log_workers(
    socket: &Path,
    targets: &[(String, String)],
    tx: &mpsc::Sender<DevLogChunk>,
) -> LogWorkers {
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(targets.len());
    for (sandbox, workspace) in targets {
        let thread_socket = socket.to_path_buf();
        let (thread_sandbox, thread_workspace) = (sandbox.clone(), workspace.clone());
        let (thread_tx, thread_stop) = (tx.clone(), Arc::clone(&stop));
        let name = format!("dev-logs-{sandbox}/{workspace}");
        match thread::Builder::new().name(name).spawn(move || {
            follow_workspace_logs(
                &thread_socket,
                &thread_sandbox,
                &thread_workspace,
                &thread_stop,
                &thread_tx,
            )
        }) {
            Ok(handle) => handles.push(handle),
            Err(error) => {
                eprintln!("enclave dev: cannot stream {sandbox}/{workspace}: {error:#}");
            }
        }
    }
    LogWorkers { stop, handles }
}

fn follow_workspace_logs(
    socket: &Path,
    sandbox: &str,
    workspace: &str,
    stop: &AtomicBool,
    tx: &mpsc::Sender<DevLogChunk>,
) {
    let mut logs = loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        match fetch_initial_logs(socket, sandbox, workspace) {
            Ok(logs) => break logs,
            Err(_) => sleep_or_stop(LOG_ERROR_RETRY_INTERVAL, stop),
        }
    };
    forward_chunk(tx, sandbox, workspace, &logs.content);
    let mut poll_interval = LOG_POLL_INTERVAL;
    while !stop.load(Ordering::Relaxed) {
        if !logs.has_more {
            sleep_or_stop(poll_interval, stop);
            if stop.load(Ordering::Relaxed) {
                return;
            }
        }
        match fetch_logs_at_offset(
            socket,
            sandbox,
            workspace,
            logs.next_offset,
            logs.stream_id.as_deref(),
        ) {
            Ok(next) => {
                logs = next;
                poll_interval = LOG_POLL_INTERVAL;
                if logs.reset {
                    forward_chunk(
                        tx,
                        sandbox,
                        workspace,
                        "log stream reset; showing current log content",
                    );
                }
                forward_chunk(tx, sandbox, workspace, &logs.content);
            }
            Err(_) => {
                poll_interval = std::cmp::min(poll_interval * 2, LOG_POLL_MAX_INTERVAL);
                sleep_or_stop(poll_interval, stop);
            }
        }
    }
}

fn forward_chunk(tx: &mpsc::Sender<DevLogChunk>, sandbox: &str, workspace: &str, content: &str) {
    if content.is_empty() {
        return;
    }
    let _ = tx.send(DevLogChunk {
        sandbox: sandbox.to_string(),
        workspace: workspace.to_string(),
        lines: content.lines().map(str::to_string).collect(),
    });
}

fn sleep_or_stop(duration: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn fetch_initial_logs(
    socket: &Path,
    sandbox: &str,
    workspace: &str,
) -> Result<WorkspaceLogsResult> {
    let response = send(
        socket,
        "workspace.logs",
        json!({
            "sandbox": sandbox,
            "workspace": workspace,
            "tail": None::<usize>,
        }),
    )?;
    serde_json::from_value(response).map_err(Into::into)
}

fn fetch_logs_at_offset(
    socket: &Path,
    sandbox: &str,
    workspace: &str,
    offset: u64,
    stream_id: Option<&str>,
) -> Result<WorkspaceLogsResult> {
    let response = send(
        socket,
        "workspace.logs",
        json!({
            "sandbox": sandbox,
            "workspace": workspace,
            "offset": offset,
            "stream_id": stream_id,
        }),
    )?;
    serde_json::from_value(response).map_err(Into::into)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WatchedFile {
    mtime: Option<SystemTime>,
    len: u64,
}

impl WatchedFile {
    fn of(path: &Path) -> Self {
        match std::fs::metadata(path) {
            Ok(metadata) => Self {
                mtime: metadata.modified().ok(),
                len: metadata.len(),
            },
            Err(_) => Self {
                mtime: None,
                len: 0,
            },
        }
    }
}

fn watch_paths(enclavefile: &Path, templates_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = vec![enclavefile.to_path_buf()];
    if let Some(dir) = templates_dir {
        collect_dir_files(dir, &mut paths);
    }
    paths.sort();
    paths.dedup();
    paths
}

fn collect_dir_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // DirEntry::file_type does not follow symlinks: a symlinked dir
        // (or a symlink cycle) must not recurse the watch snapshot forever.
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => collect_dir_files(&path, out),
            Ok(kind) if kind.is_symlink() => {}
            _ => out.push(path),
        }
    }
}

fn snapshot_watch_paths(paths: &[PathBuf]) -> BTreeMap<PathBuf, WatchedFile> {
    paths
        .iter()
        .map(|path| (path.clone(), WatchedFile::of(path)))
        .collect()
}

fn default_templates_dir(ef_path: &Path) -> Option<PathBuf> {
    let dir = ef_path.parent()?.join("templates");
    dir.is_dir().then_some(dir)
}

fn snapshot_now(ef_path: &Path, templates_dir: Option<&Path>) -> BTreeMap<PathBuf, WatchedFile> {
    let dir = templates_dir
        .map(PathBuf::from)
        .or_else(|| default_templates_dir(ef_path));
    snapshot_watch_paths(&watch_paths(ef_path, dir.as_deref()))
}

struct ChangeDebouncer {
    delay: Duration,
    last_change: Option<Instant>,
}

impl ChangeDebouncer {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            last_change: None,
        }
    }

    fn note(&mut self, changed: bool, now: Instant) {
        if changed {
            self.last_change = Some(now);
        }
    }

    fn due(&self, now: Instant) -> bool {
        self.last_change
            .is_some_and(|changed_at| now.duration_since(changed_at) >= self.delay)
    }

    fn reset(&mut self) {
        self.last_change = None;
    }
}

#[cfg(test)]
#[path = "../../tests/src/commands/dev.rs"]
mod tests;
