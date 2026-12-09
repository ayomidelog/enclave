use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use super::unit::{render_unit, UnitConfig, SYSTEM_UNIT_PATH};

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub binary: PathBuf,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub enable: bool,
    pub start: bool,
    pub socket_group: Option<String>,
    pub socket_activation: bool,
    pub stop_timeout_secs: Option<u64>,
}

pub(crate) fn default_stop_timeout_secs() -> u64 {
    (crate::daemon::shutdown::stop_budget() + std::time::Duration::from_secs(60)).as_secs()
}

pub fn install(options: &InstallOptions) -> Result<PathBuf> {
    if !systemd_available() {
        bail!("systemd is not available on this host; use `enclave daemon start` instead");
    }
    let unit = render_unit(&UnitConfig {
        binary: options.binary.clone(),
        state_dir: options.state_dir.clone(),
        socket: options.socket.clone(),
        socket_group: options.socket_group.clone(),
        stop_timeout_secs: options
            .stop_timeout_secs
            .unwrap_or_else(default_stop_timeout_secs),
    });
    crate::fsutil::write_file_atomic(Path::new(SYSTEM_UNIT_PATH), unit.as_bytes(), 0o644)
        .with_context(|| format!("failed to write {SYSTEM_UNIT_PATH}"))?;
    if options.socket_activation {
        let socket_unit =
            super::unit::render_socket_unit(&options.socket, options.socket_group.as_deref());
        crate::fsutil::write_file_atomic(
            Path::new(super::unit::SYSTEM_SOCKET_PATH),
            socket_unit.as_bytes(),
            0o644,
        )
        .with_context(|| format!("failed to write {}", super::unit::SYSTEM_SOCKET_PATH))?;
    }
    systemctl(&["daemon-reload"])?;
    if options.socket_activation {
        if options.enable {
            systemctl(&["enable", "enclave.socket"])?;
        }
        if options.start {
            systemctl(&["start", "enclave.socket"])?;
        }
        return Ok(PathBuf::from(super::unit::SYSTEM_SOCKET_PATH));
    }
    if options.enable {
        systemctl(&["enable", "enclave.service"])?;
    }
    if options.start {
        systemctl(&["start", "enclave.service"])?;
    }
    Ok(PathBuf::from(SYSTEM_UNIT_PATH))
}

pub fn uninstall() -> Result<()> {
    if !systemd_available() {
        bail!("systemd is not available on this host");
    }
    let _ = systemctl(&["stop", "enclave.service"]);
    let _ = systemctl(&["stop", "enclave.socket"]);
    let _ = systemctl(&["disable", "enclave.service"]);
    let _ = systemctl(&["disable", "enclave.socket"]);
    for path in [SYSTEM_UNIT_PATH, super::unit::SYSTEM_SOCKET_PATH] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context(format!("failed to remove {path}")),
        }
    }
    systemctl(&["daemon-reload"])?;
    Ok(())
}

pub fn control(action: &str) -> Result<String> {
    if !systemd_available() {
        bail!("systemd is not available on this host");
    }
    let allowed = ["start", "stop", "restart", "status", "enable", "disable"];
    if !allowed.contains(&action) {
        bail!("unsupported systemd action {action}");
    }
    let output = Command::new("systemctl")
        .args([action, "enclave.service", "--no-pager"])
        .output()
        .context("failed to run systemctl")?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() && action != "status" {
        bail!("systemctl {action} failed: {}", text.trim());
    }
    Ok(text)
}

pub fn logs(lines: usize, follow: bool) -> Result<()> {
    if !systemd_available() {
        bail!("systemd is not available on this host");
    }
    let mut command = Command::new("journalctl");
    command
        .arg("-u")
        .arg("enclave.service")
        .arg("-n")
        .arg(lines.to_string())
        .arg("--no-pager");
    if follow {
        command.arg("-f");
    }
    let status = command.status().context("failed to run journalctl")?;
    if !status.success() {
        bail!("journalctl exited with {status}");
    }
    Ok(())
}

pub fn systemd_available() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

fn systemctl(args: &[&str]) -> Result<()> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .context("failed to run systemctl")?;
    if !output.status.success() {
        bail!(
            "systemctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}
