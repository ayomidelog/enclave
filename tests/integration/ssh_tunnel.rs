//! SSH tunnel mode against a private sshd on loopback.
//!
//! The test runs its own sshd on a high port with throwaway host and client
//! keys, so it touches neither the system sshd configuration nor any user
//! key: the daemon socket stays root-only and the tunnel authenticates as
//! root with the throwaway client key. It proves the CLI reaches the daemon
//! through the tunnel for reads and writes, that a dead destination fails
//! with the tunnel error rather than a local autostart, and that no `ssh`
//! child outlives the command.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use super::support::{enclave_binary, root_only, state_dir, TestDaemon};

#[test]
#[ignore = "requires root privileges and OpenSSH client/server binaries"]
fn ssh_tunnel_reaches_a_daemon_over_a_private_sshd() {
    if !root_only() {
        return;
    }
    if !ssh_available() {
        eprintln!("skipping ssh_tunnel: sshd or ssh-keygen is missing");
        return;
    }
    let Some(sshd_binary) = absolute_helper("sshd") else {
        eprintln!("skipping ssh_tunnel: sshd is not on PATH");
        return;
    };
    let state = state_dir("enclave-int-ssh-tunnel");
    let socket_dir = state_dir("enclave-int-ssh-tunnel-socket");
    let key_dir = state_dir("enclave-int-ssh-tunnel-keys");

    let mut daemon = TestDaemon::new(&state, &socket_dir);
    daemon.start();
    let socket = socket_dir.join("manager.sock");

    let sshd = PrivateSshd::start(&sshd_binary, &key_dir);
    let destination = format!("root@127.0.0.1:{}", sshd.port);

    let ping = tunnel_cli(&destination, &socket, &sshd, &["ping"]);
    assert!(
        ping.status.success(),
        "tunnel ping failed: {}{}",
        String::from_utf8_lossy(&ping.stdout),
        String::from_utf8_lossy(&ping.stderr)
    );
    assert!(
        String::from_utf8_lossy(&ping.stdout).contains("pong"),
        "{}",
        String::from_utf8_lossy(&ping.stdout)
    );

    let list = tunnel_cli(&destination, &socket, &sshd, &["list"]);
    assert!(
        list.status.success(),
        "tunnel list failed: {}{}",
        String::from_utf8_lossy(&list.stdout),
        String::from_utf8_lossy(&list.stderr)
    );

    let create = tunnel_cli(
        &destination,
        &socket,
        &sshd,
        &["project", "shared", "create", "sshprobe"],
    );
    assert!(
        create.status.success(),
        "tunnel project create failed: {}{}",
        String::from_utf8_lossy(&create.stdout),
        String::from_utf8_lossy(&create.stderr)
    );
    let remove = tunnel_cli(
        &destination,
        &socket,
        &sshd,
        &["project", "shared", "remove", "sshprobe"],
    );
    assert!(
        remove.status.success(),
        "tunnel project remove failed: {}{}",
        String::from_utf8_lossy(&remove.stdout),
        String::from_utf8_lossy(&remove.stderr)
    );

    let closed = free_port();
    let failed = tunnel_cli(
        &format!("root@127.0.0.1:{closed}"),
        &socket,
        &sshd,
        &["ping"],
    );
    assert!(
        !failed.status.success(),
        "a dead destination must fail: {}",
        String::from_utf8_lossy(&failed.stdout)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&failed.stdout),
        String::from_utf8_lossy(&failed.stderr)
    );
    assert!(
        combined.contains("SSH tunnel"),
        "a dead destination must report the tunnel: {combined}"
    );
    assert!(
        !combined.contains("automatic local start"),
        "a dead destination must not autostart locally: {combined}"
    );

    assert_no_tunnel_child(&socket);

    drop(daemon);
    sshd.stop();
    let _ = fs::remove_dir_all(socket_dir);
    let _ = fs::remove_dir_all(state);
    let _ = fs::remove_dir_all(key_dir);
}

/// Run one CLI command through the tunnel, pinning the throwaway host key.
fn tunnel_cli(
    destination: &str,
    socket: &Path,
    sshd: &PrivateSshd,
    args: &[&str],
) -> std::process::Output {
    let mut full = vec![
        "--ssh".to_string(),
        destination.to_string(),
        "--ssh-socket".to_string(),
        socket.to_str().expect("socket path").to_string(),
        "--ssh-identity".to_string(),
        sshd.client_key
            .to_str()
            .expect("client key path")
            .to_string(),
        "--ssh-opt".to_string(),
        format!("UserKnownHostsFile={}", sshd.known_hosts.display()),
        "--json".to_string(),
    ];
    full.extend(args.iter().map(|arg| arg.to_string()));
    Command::new(enclave_binary())
        .args(&full)
        .output()
        .expect("run the CLI over the tunnel")
}

fn ssh_available() -> bool {
    let sshd = Command::new("sshd").arg("-T").output();
    let keygen = Command::new("ssh-keygen").arg("--help").output();
    sshd.is_ok() && keygen.is_ok()
}

/// Resolve a helper to an absolute path.
///
/// `sshd` re-executes itself when it daemonizes and refuses a relative
/// argv[0], so the test must spawn it by absolute path.
fn absolute_helper(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| {
                candidate.is_absolute() && candidate.is_file() && is_executable(candidate)
            })
    })
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: &Path) -> bool {
    false
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind a free port")
        .local_addr()
        .expect("read the free port")
        .port()
}

/// An sshd on loopback with throwaway keys, killed when the test ends.
struct PrivateSshd {
    port: u16,
    pid: u32,
    pid_file: PathBuf,
    client_key: PathBuf,
    known_hosts: PathBuf,
}

impl PrivateSshd {
    fn start(binary: &Path, dir: &Path) -> Self {
        fs::create_dir_all(dir).expect("create key directory");
        let host_key = dir.join("ssh_host_ed25519_key");
        run(&[
            "ssh-keygen",
            "-t",
            "ed25519",
            "-N",
            "",
            "-q",
            "-f",
            host_key.to_str().expect("host key path"),
        ]);
        let client_key = dir.join("client_key");
        run(&[
            "ssh-keygen",
            "-t",
            "ed25519",
            "-N",
            "",
            "-q",
            "-f",
            client_key.to_str().expect("client key path"),
        ]);
        let public = fs::read_to_string(format!("{}.pub", client_key.display()))
            .expect("read the client public key");
        let authorized = dir.join("authorized_keys");
        fs::write(&authorized, public).expect("write authorized_keys");

        let port = free_port();
        let pid_file = dir.join("sshd.pid");
        let log = dir.join("sshd.log");
        // Pin the throwaway host key so the tunnel keeps strict host-key
        // checking instead of trusting whatever answers.
        let host_public = fs::read_to_string(format!("{}.pub", host_key.display()))
            .expect("read the host public key");
        let mut fields = host_public.split_whitespace();
        let known_hosts = dir.join("known_hosts");
        fs::write(
            &known_hosts,
            format!(
                "[127.0.0.1]:{} {} {}\n",
                port,
                fields.next().expect("key type"),
                fields.next().expect("key body"),
            ),
        )
        .expect("write known_hosts");
        let started = Command::new(binary)
            .arg("-p")
            .arg(port.to_string())
            .arg("-o")
            .arg(format!("PidFile={}", pid_file.display()))
            .arg("-o")
            .arg(format!("HostKey={}", host_key.display()))
            .arg("-o")
            .arg(format!("AuthorizedKeysFile={}", authorized.display()))
            .arg("-o")
            .arg("PasswordAuthentication=no")
            .arg("-o")
            .arg("KbdInteractiveAuthentication=no")
            .arg("-o")
            .arg("ChallengeResponseAuthentication=no")
            .arg("-o")
            .arg("PermitRootLogin=prohibit-password")
            .arg("-o")
            .arg("StrictModes=no")
            .arg("-o")
            .arg("PubkeyAuthentication=yes")
            .arg("-E")
            .arg(&log)
            .output()
            .expect("start sshd");
        assert!(
            started.status.success(),
            "sshd refused to start: {}{}",
            String::from_utf8_lossy(&started.stdout),
            String::from_utf8_lossy(&started.stderr)
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "sshd did not listen: {}",
                fs::read_to_string(&log).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let pid: u32 = fs::read_to_string(&pid_file)
            .expect("read the sshd pid")
            .trim()
            .parse()
            .expect("parse the sshd pid");
        Self {
            port,
            pid,
            pid_file,
            client_key,
            known_hosts,
        }
    }

    fn stop(&self) {
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if unsafe { libc::kill(self.pid as libc::pid_t, 0) } != 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = fs::remove_file(&self.pid_file);
    }
}

impl Drop for PrivateSshd {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(argv: &[&str]) {
    let (binary, args) = argv.split_first().expect("command");
    let output = Command::new(binary)
        .args(args)
        .output()
        .expect("run a helper");
    assert!(
        output.status.success(),
        "{binary} {args:?} failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// No `ssh` child forwarding this socket may outlive the commands above.
///
/// The socket path is part of the tunnel child's `-L` argument, but also
/// of the daemon's own `--socket` flag, so the listing matches on the
/// command name too: only a process that *is* `ssh` counts as a leak.
fn assert_no_tunnel_child(socket: &Path) {
    let output = Command::new("ps")
        .args(["-eo", "args"])
        .output()
        .expect("list processes");
    let path = socket.to_str().expect("socket path");
    let listing = String::from_utf8_lossy(&output.stdout).into_owned();
    let leaked: Vec<&str> = listing
        .lines()
        .filter(|line| {
            line.contains(path)
                && line
                    .split_whitespace()
                    .next()
                    .is_some_and(|command| command == "ssh" || command.ends_with("/ssh"))
        })
        .collect();
    assert!(
        leaked.is_empty(),
        "an ssh tunnel outlived its command: {leaked:?}"
    );
}
