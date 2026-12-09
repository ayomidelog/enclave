//! Ephemeral daemons for Rust integration tests.
//!
//! Spawns a real daemon on a temp socket with a temp state dir and tears it
//! down on dispose, mirroring the TypeScript `SpawnedEnclave` so Rust test
//! suites get the same lifecycle without shelling out.

use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

use crate::error::ClientError;
use crate::Client;

/// A daemon spawned for one test, with its socket and state under one root.
pub struct EphemeralDaemon {
    root: PathBuf,
    socket: PathBuf,
    child: Option<Child>,
    client: Client,
}

/// Options for [`EphemeralDaemon::spawn`].
#[derive(Debug, Clone, Default)]
pub struct SpawnOptions {
    /// Daemon binary. Defaults to `ENCLAVE_BIN` or a `target/debug/enclave`
    /// found above the current directory.
    pub binary: Option<PathBuf>,
    /// Prefix for the temp root directory.
    pub prefix: Option<String>,
    /// How long to wait for readiness.
    pub timeout: Option<Duration>,
    /// Extra environment for the daemon process.
    pub env: Vec<(String, String)>,
}

impl EphemeralDaemon {
    pub fn spawn(options: SpawnOptions) -> Result<Self, ClientError> {
        let binary = options.binary.or_else(find_binary).ok_or_else(|| {
            ClientError::Protocol(
                "set ENCLAVE_BIN to the enclave binary to spawn test daemons".to_string(),
            )
        })?;
        let root = std::env::temp_dir().join(format!(
            "{}{}-{}",
            options.prefix.as_deref().unwrap_or("enclave-spawn-"),
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).map_err(|source| ClientError::Io {
            context: "failed to create ephemeral daemon root",
            source,
        })?;
        let socket = root.join("manager.sock");
        let mut command = std::process::Command::new(&binary);
        command
            .arg("--socket")
            .arg(&socket)
            .arg("daemon")
            .arg("run")
            .arg("--state-dir")
            .arg(root.join("state"))
            .arg("--pid-file")
            .arg(root.join("manager.pid"))
            .envs(options.env.iter().map(|(key, value)| (key, value)))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = command.spawn().map_err(|source| ClientError::Io {
            context: "failed to spawn ephemeral daemon",
            source,
        })?;
        let client = Client::new(&socket);
        let timeout = options.timeout.unwrap_or(Duration::from_secs(30));
        let daemon = Self {
            root,
            socket,
            child: Some(child),
            client,
        };
        if let Err(error) = daemon.client.wait_ready(timeout) {
            let _ = daemon.dispose();
            return Err(error);
        }
        Ok(daemon)
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn dispose(mut self) -> Result<(), ClientError> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            child.wait_timeout();
        }
        let _ = std::fs::remove_dir_all(&self.root);
        Ok(())
    }
}

trait WaitTimeout {
    fn wait_timeout(&mut self);
}

impl WaitTimeout for Child {
    fn wait_timeout(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.try_wait().unwrap_or(None).is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn find_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ENCLAVE_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let mut current = std::env::current_dir().ok()?;
    loop {
        let candidate = current.join("target/debug/enclave");
        if candidate.is_file() {
            return Some(candidate);
        }
        if !current.pop() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "spawns a real daemon; needs root and ENCLAVE_BIN"]
    fn ephemeral_daemon_serves_and_cleans_up() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let daemon = EphemeralDaemon::spawn(SpawnOptions::default()).expect("spawn");
        let info: serde_json::Value = daemon.client().get("/v1/daemon").expect("info");
        assert!(info["daemon_version"].is_string());
        let root = daemon.root.clone();
        daemon.dispose().expect("dispose");
        assert!(!root.exists(), "root removed");
    }
}
