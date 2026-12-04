//! An SSH tunnel that forwards a remote daemon socket to a local path.
//!
//! The tunnel shells out to OpenSSH, which forwards the remote Unix socket
//! over the encrypted connection; no listener is needed on either side and
//! the daemon authenticates the caller as the SSH user through the socket's
//! peer credentials, exactly as for a local connection. The tunnel owns the
//! `ssh` child process: dropping it kills the child and removes the local
//! socket.
//!
//! A tunnel is established once and shared by every request on it, so it is
//! deliberately not part of [`crate::ClientConfig`]: a client builds on top
//! of the forwarded path with [`crate::Client::new`].
//!
//! ```no_run
//! use enclave_client::ssh::{SshOptions, SshTunnel};
//! use enclave_client::Client;
//!
//! let tunnel = SshTunnel::establish(&SshOptions {
//!     destination: "deploy@build-01".to_string(),
//!     ..SshOptions::default()
//! })?;
//! let sandboxes = Client::new(tunnel.path()).get("/v1/sandboxes")?;
//! # Ok::<(), enclave_client::ClientError>(())
//! ```

use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::ClientError;

const READY_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// How to reach a remote daemon over SSH.
#[derive(Debug, Clone, Default)]
pub struct SshOptions {
    /// The SSH destination, passed to `ssh` as is (`user@host`).
    pub destination: String,
    /// An SSH port, passed as `-p`. None means the ssh default.
    pub port: Option<u16>,
    /// The daemon socket path on the remote host.
    pub remote_socket: PathBuf,
    /// An identity file, passed as `-i`. None uses the ssh configuration.
    pub identity_file: Option<PathBuf>,
    /// Extra `-o` options as `key, value` pairs, for host-key policy,
    /// timeouts, and anything else the caller's ssh setup does not cover.
    pub ssh_options: Vec<(String, String)>,
    /// How long to wait for the forwarded socket to appear.
    pub connect_timeout: Option<Duration>,
    /// The ssh binary. None resolves `ssh` from `PATH`; set it to point
    /// the tunnel at a wrapper, or to a stub in tests.
    pub ssh_binary: Option<PathBuf>,
}

impl SshOptions {
    /// Read the tunnel from the environment: `ENCLAVE_SSH` names the
    /// destination, `ENCLAVE_SSH_SOCKET` the remote socket path, and
    /// `ENCLAVE_SSH_IDENTITY` an identity file.
    pub fn from_env() -> Option<Self> {
        let destination = std::env::var("ENCLAVE_SSH").ok()?;
        if destination.trim().is_empty() {
            return None;
        }
        let (destination, port) = split_host_port(&destination);
        Some(Self {
            destination,
            port,
            remote_socket: std::env::var_os("ENCLAVE_SSH_SOCKET")
                .map(PathBuf::from)
                .unwrap_or_default(),
            identity_file: std::env::var_os("ENCLAVE_SSH_IDENTITY").map(PathBuf::from),
            ssh_options: Vec::new(),
            connect_timeout: None,
            ssh_binary: None,
        })
    }

    fn timeout(&self) -> Duration {
        self.connect_timeout.unwrap_or(Duration::from_secs(30))
    }

    fn binary(&self) -> PathBuf {
        self.ssh_binary
            .clone()
            .unwrap_or_else(|| PathBuf::from("ssh"))
    }
}

/// Split an optional `:port` suffix off an SSH destination.
///
/// A plain `host:port` splits at the last colon when the tail is numeric,
/// and `[v6]:port` splits after the bracket; anything else passes through
/// untouched so `ssh` itself reports what it cannot parse.
pub fn split_host_port(destination: &str) -> (String, Option<u16>) {
    if let Some(rest) = destination.strip_prefix('[') {
        let Some((head, tail)) = rest.split_once(']') else {
            return (destination.to_string(), None);
        };
        let Some(port) = tail.strip_prefix(':').filter(|tail| !tail.is_empty()) else {
            return (destination.to_string(), None);
        };
        return match port.parse::<u16>() {
            Ok(port) => (format!("[{head}]"), Some(port)),
            Err(_) => (destination.to_string(), None),
        };
    }
    let Some((head, tail)) = destination.rsplit_once(':') else {
        return (destination.to_string(), None);
    };
    if head.is_empty() || !tail.chars().all(|char| char.is_ascii_digit()) {
        return (destination.to_string(), None);
    }
    match tail.parse::<u16>() {
        Ok(port) => (head.to_string(), Some(port)),
        Err(_) => (destination.to_string(), None),
    }
}

/// A parsed `ssh://` connection URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshUrl {
    pub destination: String,
    pub port: Option<u16>,
    /// The remote socket path embedded in the URL, if any.
    pub remote_socket: Option<PathBuf>,
}

/// Parse `ssh://[user@]host[:port][/remote/socket]`.
///
/// The destination passes to `ssh` as is; only the scheme, the empty
/// destination, and the optional port are interpreted here.
pub fn parse_ssh_url(url: &str) -> Result<SshUrl, ClientError> {
    let ssh_error = |message: &str| ClientError::Ssh {
        destination: url.to_string(),
        message: message.to_string(),
    };
    let Some(rest) = url.strip_prefix("ssh://") else {
        return Err(ssh_error("an SSH connection URL starts with ssh://"));
    };
    let (head, path) = match rest.split_once('/') {
        Some((head, path)) => (head, Some(path)),
        None => (rest, None),
    };
    if head.trim().is_empty() {
        return Err(ssh_error("ssh:// must name a destination"));
    }
    let remote_socket = match path {
        None | Some("") => None,
        Some(path) => Some(PathBuf::from(format!("/{path}"))),
    };
    let (destination, port) = split_host_port(head);
    Ok(SshUrl {
        destination,
        port,
        remote_socket,
    })
}

/// A live SSH tunnel forwarding a remote daemon socket.
#[derive(Debug)]
pub struct SshTunnel {
    child: Child,
    directory: PathBuf,
    local: PathBuf,
}

impl SshTunnel {
    /// Start `ssh` with Unix-socket forwarding and wait for the local path.
    pub fn establish(options: &SshOptions) -> Result<Self, ClientError> {
        if options.destination.trim().is_empty() {
            return Err(ClientError::Ssh {
                destination: String::new(),
                message: "an SSH destination is required".to_string(),
            });
        }
        if options.remote_socket.as_os_str().is_empty() {
            return Err(ClientError::Ssh {
                destination: options.destination.clone(),
                message: "an SSH remote socket path is required".to_string(),
            });
        }
        let directory = tunnel_directory()?;
        let local = directory.join("manager.sock");
        let forward = format!("{}:{}", local.display(), options.remote_socket.display());
        let mut command = Command::new(options.binary());
        command
            .args(ssh_args(options, &forward))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|source| ClientError::Ssh {
            destination: options.destination.clone(),
            message: format!("failed to start ssh: {source}"),
        })?;
        let deadline = Instant::now() + options.timeout();
        let tunnel = loop {
            if UnixStream::connect(&local).is_ok() {
                break Self {
                    child,
                    directory,
                    local,
                };
            }
            if let Some(status) = child.try_wait().map_err(|source| ClientError::Ssh {
                destination: options.destination.clone(),
                message: format!("failed to poll ssh: {source}"),
            })? {
                let stderr = read_stderr(&mut child);
                cleanup(&local, &directory);
                return Err(ClientError::Ssh {
                    destination: options.destination.clone(),
                    message: format!(
                        "ssh exited with {status} before the forward was ready{}",
                        stderr_tail(&stderr),
                    ),
                });
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let stderr = read_stderr(&mut child);
                cleanup(&local, &directory);
                return Err(ClientError::Ssh {
                    destination: options.destination.clone(),
                    message: format!(
                        "the forwarded socket did not appear within {}s{}",
                        options.timeout().as_secs(),
                        stderr_tail(&stderr),
                    ),
                });
            }
            std::thread::sleep(READY_POLL_INTERVAL);
        };
        Ok(tunnel)
    }

    /// The local path the remote socket is forwarded to.
    pub fn path(&self) -> &Path {
        &self.local
    }
}

impl Drop for SshTunnel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        cleanup(&self.local, &self.directory);
    }
}

/// The `ssh` command line for a tunnel.
///
/// The fixed flags come first: `-nNT` detaches stdin and runs no remote
/// command, `BatchMode` refuses interactive prompts instead of hanging a
/// non-terminal caller, and `ExitOnForwardFailure` makes a failed forward
/// fail the command rather than sit connected but useless. Host keys,
/// identity files, and anything else come from the caller's ssh
/// configuration plus the explicit options, which is where SSH operators
/// expect them.
fn ssh_args(options: &SshOptions, forward: &str) -> Vec<String> {
    let mut args = vec![
        "-nNT".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-L".to_string(),
        forward.to_string(),
    ];
    if let Some(port) = options.port {
        args.extend(["-p".to_string(), port.to_string()]);
    }
    if let Some(identity) = options.identity_file.as_ref() {
        args.extend(["-i".to_string(), identity.display().to_string()]);
    }
    for (key, value) in &options.ssh_options {
        args.extend(["-o".to_string(), format!("{key}={value}")]);
    }
    args.push(options.destination.clone());
    args
}

/// A private directory for the forwarded socket.
///
/// The temporary directory is shared, so the tunnel directory is created
/// mode 0700: only the caller can reach the forwarded daemon socket.
fn tunnel_directory() -> Result<PathBuf, ClientError> {
    let directory = std::env::temp_dir().join(format!(
        "enclave-ssh-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|source| ClientError::Io {
            context: "failed to create the SSH tunnel directory",
            source,
        })?;
    Ok(directory)
}

fn read_stderr(child: &mut Child) -> String {
    let mut stderr = String::new();
    if let Some(pipe) = child.stderr.as_mut() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    stderr
}

/// The last stderr line, when ssh said anything useful.
fn stderr_tail(stderr: &str) -> String {
    stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .last()
        .map(|line| format!(": {line}"))
        .unwrap_or_default()
}

fn cleanup(local: &Path, directory: &Path) {
    let _ = std::fs::remove_file(local);
    let _ = std::fs::remove_dir(directory);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_plain_host_port_pairs() {
        assert_eq!(
            split_host_port("build-01:2222"),
            ("build-01".to_string(), Some(2222))
        );
        assert_eq!(
            split_host_port("deploy@build-01:2222"),
            ("deploy@build-01".to_string(), Some(2222))
        );
    }

    #[test]
    fn leaves_bare_destinations_for_ssh_to_parse() {
        assert_eq!(
            split_host_port("deploy@build-01"),
            ("deploy@build-01".to_string(), None)
        );
        assert_eq!(
            split_host_port("build-01:notaport"),
            ("build-01:notaport".to_string(), None)
        );
        assert_eq!(
            split_host_port("build-01:99999"),
            ("build-01:99999".to_string(), None)
        );
        assert_eq!(split_host_port("[::1]"), ("[::1]".to_string(), None));
        assert_eq!(
            split_host_port("[::1]:2222"),
            ("[::1]".to_string(), Some(2222))
        );
        assert_eq!(
            split_host_port("[::1]:notaport"),
            ("[::1]:notaport".to_string(), None)
        );
    }

    #[test]
    fn parses_ssh_connection_urls() {
        assert_eq!(
            parse_ssh_url("ssh://deploy@build-01").expect("url"),
            SshUrl {
                destination: "deploy@build-01".to_string(),
                port: None,
                remote_socket: None,
            }
        );
        assert_eq!(
            parse_ssh_url("ssh://build-01:2222/run/enclave/manager.sock").expect("url"),
            SshUrl {
                destination: "build-01".to_string(),
                port: Some(2222),
                remote_socket: Some(PathBuf::from("/run/enclave/manager.sock")),
            }
        );
        assert!(parse_ssh_url("ssh://").is_err());
        assert!(parse_ssh_url("ssh:///run/x.sock").is_err());
        assert!(parse_ssh_url("http://build-01").is_err());
    }

    #[test]
    fn tunnel_args_carry_identity_port_and_options() {
        let options = SshOptions {
            destination: "deploy@build-01".to_string(),
            port: Some(2222),
            remote_socket: PathBuf::from("/run/enclave/manager.sock"),
            identity_file: Some(PathBuf::from("/tmp/client_key")),
            ssh_options: vec![("StrictHostKeyChecking".to_string(), "yes".to_string())],
            connect_timeout: None,
            ssh_binary: None,
        };
        assert_eq!(
            ssh_args(&options, "/tmp/local.sock:/run/enclave/manager.sock"),
            vec![
                "-nNT",
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-L",
                "/tmp/local.sock:/run/enclave/manager.sock",
                "-p",
                "2222",
                "-i",
                "/tmp/client_key",
                "-o",
                "StrictHostKeyChecking=yes",
                "deploy@build-01",
            ]
        );
    }
}
