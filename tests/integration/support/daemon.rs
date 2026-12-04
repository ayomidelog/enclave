//! A daemon a test starts itself, so it can kill it or ask it to repair.
//!
//! The CLI is used rather than the library because the daemon is the process
//! under test: a crash has to take the thing that owns the state with it, and
//! an in-process call cannot be killed without taking the test with it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use enclave::operation::load;

pub(crate) struct TestDaemon {
    binary: PathBuf,
    state_dir: PathBuf,
    socket: PathBuf,
    pid_file: PathBuf,
    running: bool,
    pid: Option<u32>,
}

impl TestDaemon {
    pub(crate) fn new(state_dir: &Path, socket_dir: &Path) -> Self {
        Self {
            binary: enclave_binary(),
            state_dir: state_dir.to_path_buf(),
            socket: socket_dir.join("manager.sock"),
            pid_file: socket_dir.join("manager.pid"),
            running: false,
            pid: None,
        }
    }

    /// Run one CLI command against this daemon and return its output.
    pub(crate) fn cli(&self, args: &[&str]) -> std::process::Output {
        Command::new(&self.binary)
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .output()
            .expect("run the enclave CLI")
    }

    /// Run one CLI command and require it to succeed.
    pub(crate) fn cli_ok(&self, args: &[&str]) {
        let output = self.cli(args);
        assert!(
            output.status.success(),
            "enclave {} failed: {}{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Run a CLI command in the background so a test can kill the daemon while it
    /// runs.
    pub(crate) fn spawn(&self, args: &[&str]) -> std::process::Child {
        Command::new(&self.binary)
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the enclave CLI")
    }

    /// Start the daemon and wait for it to answer.
    pub(crate) fn start(&mut self) {
        self.start_with_args(&[]);
    }

    pub(crate) fn start_with_args(&mut self, extra: &[&str]) {
        self.start_with(&[], extra);
    }

    pub(crate) fn start_with_env(&mut self, env: &[(&str, &str)], extra: &[&str]) {
        self.start_with(env, extra);
    }

    fn start_with(&mut self, env: &[(&str, &str)], extra: &[&str]) {
        let output = Command::new(&self.binary)
            .envs(env.iter().copied())
            .args(["--socket"])
            .arg(&self.socket)
            .args(["daemon", "start", "--state-dir"])
            .arg(&self.state_dir)
            .args(["--pid-file"])
            .arg(&self.pid_file)
            .args(["--wait-secs", "20"])
            .args(extra)
            .output()
            .expect("start the daemon");
        assert!(
            output.status.success(),
            "daemon start failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        self.running = true;
        self.pid = fs::read_to_string(&self.pid_file)
            .ok()
            .and_then(|text| text.trim().parse().ok());
    }

    pub(crate) fn pid(&self) -> u32 {
        fs::read_to_string(&self.pid_file)
            .expect("the daemon writes its pid file")
            .trim()
            .parse()
            .expect("the pid file holds a pid")
    }

    /// Kill the daemon the way a machine losing power would: no signal it can catch.
    pub(crate) fn kill(&mut self) {
        assert!(self.running, "the daemon is not running");
        let pid = self.pid();
        let result = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        assert_eq!(result, 0, "kill the daemon at pid {pid}");
        self.running = false;
        // The pid is reaped by its parent, and the socket is the only thing the next
        // start has to replace, so wait for the process to be gone rather than for a
        // fixed time.
        let deadline = Instant::now() + Duration::from_secs(10);
        while Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "daemon pid {pid} survived SIGKILL"
        );
    }

    /// The phase the newest journal record of one kind is in, when there is one.
    pub(crate) fn phase_of(&self, kind: &str) -> Option<String> {
        let root = self.state_dir.join("operations");
        let entries = fs::read_dir(root).ok()?;
        let mut newest: Option<(String, String)> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(id) = path.file_stem().and_then(|name| name.to_str()) else {
                continue;
            };
            let Ok(record) = load(&self.state_dir, id) else {
                continue;
            };
            if record.kind != kind {
                continue;
            }
            if newest
                .as_ref()
                .is_none_or(|(current, _)| record.updated_at >= *current)
            {
                newest = Some((record.updated_at.clone(), record.phase.clone()));
            }
        }
        newest.map(|(_, phase)| phase)
    }

    /// Block until the operation of one kind reaches a phase, or give up.
    ///
    /// Returns whether the phase was reached. A caller that kills on a false return is
    /// testing nothing, so every caller asserts on it.
    pub(crate) fn wait_for_phase(&self, kind: &str, phase: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.phase_of(kind).as_deref() == Some(phase) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        false
    }

    /// The last `lines` lines of the daemon's log.
    ///
    /// The log lives beside the socket and the fixture's guard removes it, so a
    /// test that wants to report what the daemon decided has to read it while the
    /// daemon is still running rather than after the guard has cleaned up.
    pub(crate) fn log_tail(&self, lines: usize) -> String {
        let path = self
            .socket
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("daemon.log");
        let Ok(raw) = fs::read_to_string(&path) else {
            return format!("<no daemon log at {}>", path.display());
        };
        let all: Vec<&str> = raw.lines().collect();
        let start = all.len().saturating_sub(lines);
        all[start..].join("\n")
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if !self.running {
            return;
        }
        // Tests remove the socket directory before this runs, so a stop over
        // the socket usually fails; fall back to the recorded pid instead of
        // leaking the daemon. The cmdline check keeps a recycled pid safe.
        let _ = self.cli(&["daemon", "stop"]);
        let Some(pid) = self.pid else { return };
        if !is_our_daemon(pid, &self.socket) {
            return;
        }
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while is_our_daemon(pid, &self.socket) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if is_our_daemon(pid, &self.socket) {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
            // A SIGKILLed daemon still holds the state directory as its
            // working directory until it exits; tests remove that directory
            // next, so wait it out instead of racing rmdir.
            let deadline = Instant::now() + Duration::from_secs(5);
            while is_our_daemon(pid, &self.socket) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        // The daemon is dead, so nothing can recreate or mutate the
        // directories underneath the removal anymore. Tests remove them
        // first as a courtesy, but a live daemon racing that walk leaves
        // shutdown files behind; this second pass is the backstop. A
        // panicking test keeps its state for debugging.
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.state_dir);
            if let Some(socket_dir) = self.socket.parent() {
                let _ = std::fs::remove_dir_all(socket_dir);
            }
        }
    }
}

fn is_our_daemon(pid: u32, socket: &Path) -> bool {
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let cmdline = String::from_utf8_lossy(&cmdline);
    cmdline.contains("enclave") && cmdline.contains(&socket.display().to_string())
}

pub(crate) fn enclave_binary() -> PathBuf {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_enclave") {
        return PathBuf::from(path);
    }
    let exe = std::env::current_exe().expect("resolve the test executable");
    exe.parent()
        .and_then(Path::parent)
        .expect("resolve the debug directory")
        .join("enclave")
}
