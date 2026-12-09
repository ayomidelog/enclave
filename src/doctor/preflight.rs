use std::path::Path;

use schemars::JsonSchema;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct PreflightCheck {
    pub check: String,
    pub status: String,
    pub message: String,
    pub remediation: Option<String>,
    pub capability_impact: Option<String>,
}

impl PreflightCheck {
    fn new(
        check: &str,
        status: &str,
        message: impl Into<String>,
        remediation: Option<&str>,
        impact: Option<&str>,
    ) -> Self {
        Self {
            check: check.to_string(),
            status: status.to_string(),
            message: message.into(),
            remediation: remediation.map(str::to_string),
            capability_impact: impact.map(str::to_string),
        }
    }
}

pub fn preflight(state_dir: &Path, socket: &Path) -> Vec<PreflightCheck> {
    vec![
        kernel(),
        user_namespaces(),
        overlay(),
        cgroup_v2(),
        idmapped(),
        tool(
            "util_linux",
            &["mount", "unshare", "nsenter", "setpriv"],
            "install util-linux",
        ),
        tool("iproute2", &["ip"], "install iproute2"),
        iptables(),
        optional_tool(
            "debootstrap",
            &["debootstrap"],
            "install debootstrap or use cached_rootfs",
        ),
        loop_devices(),
        state_dir_check(state_dir),
        socket_access(socket),
    ]
}

pub fn failed(checks: &[PreflightCheck]) -> bool {
    checks.iter().any(|check| check.status == "fail")
}

fn kernel() -> PreflightCheck {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_string())
        .unwrap_or_default();
    let version = parse_kernel(&release);
    match version {
        Some((major, minor)) if (major, minor) >= (5, 12) => PreflightCheck::new(
            "kernel_version",
            "pass",
            format!("Linux {release}"),
            None,
            None,
        ),
        Some((major, minor)) if (major, minor) >= (5, 4) => PreflightCheck::new(
            "kernel_version",
            "warn",
            format!("Linux {release} is below the recommended 5.12"),
            Some("upgrade the kernel for idmapped mounts"),
            Some("idmapped home mounts are unavailable"),
        ),
        _ => PreflightCheck::new(
            "kernel_version",
            "fail",
            format!("Linux {release} is too old"),
            Some("use a kernel 5.4 or newer with namespaces and OverlayFS"),
            Some("Enclave cannot start workspaces"),
        ),
    }
}

fn user_namespaces() -> PreflightCheck {
    let path = Path::new("/proc/sys/user/max_user_namespaces");
    let enabled = path
        .exists()
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|max| max > 0);
    if enabled && Path::new("/proc/self/ns/user").exists() {
        PreflightCheck::new(
            "user_namespaces",
            "pass",
            "user namespaces are enabled",
            None,
            None,
        )
    } else {
        PreflightCheck::new(
            "user_namespaces",
            "fail",
            "user namespaces are disabled or restricted",
            Some("enable user namespaces in sysctl or the container profile"),
            Some("workspace isolation cannot start"),
        )
    }
}

fn overlay() -> PreflightCheck {
    if crate::doctor::overlay_available() {
        PreflightCheck::new("overlayfs", "pass", "overlayfs is available", None, None)
    } else {
        PreflightCheck::new(
            "overlayfs",
            "warn",
            "overlayfs is not available",
            Some("run modprobe overlay or build the kernel with CONFIG_OVERLAY_FS"),
            Some("cached rootfs layers fall back to copying"),
        )
    }
}

fn cgroup_v2() -> PreflightCheck {
    if crate::doctor::cgroup_v2_available() {
        PreflightCheck::new("cgroup_v2", "pass", "cgroup v2 is mounted", None, None)
    } else {
        PreflightCheck::new(
            "cgroup_v2",
            "warn",
            "cgroup v2 unified hierarchy is not mounted",
            Some("mount cgroup2 on /sys/fs/cgroup"),
            Some("resource limits fall back to rlimits"),
        )
    }
}

fn idmapped() -> PreflightCheck {
    if crate::doctor::idmapped_mounts_available() {
        PreflightCheck::new(
            "idmapped_mounts",
            "pass",
            "idmapped mounts are supported",
            None,
            None,
        )
    } else {
        PreflightCheck::new(
            "idmapped_mounts",
            "warn",
            "idmapped mounts are unavailable",
            Some("use kernel 5.12 or newer with util-linux mount support"),
            Some("workspace homes use a non-idmapped bind"),
        )
    }
}

fn iptables() -> PreflightCheck {
    if !command_exists("iptables") {
        return PreflightCheck::new(
            "iptables",
            "warn",
            "iptables is not installed",
            Some("install iptables-nft or iptables-legacy"),
            Some("workspace networking is unavailable"),
        );
    }
    let backend = std::fs::read_link("/etc/alternatives/iptables")
        .ok()
        .and_then(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| name.contains("nft") || name.contains("legacy"))
        .unwrap_or_else(|| "unknown".to_string());
    PreflightCheck::new(
        "iptables",
        "pass",
        format!("iptables is available (backend {backend})"),
        None,
        None,
    )
}

fn loop_devices() -> PreflightCheck {
    if Path::new("/dev/loop-control").exists() {
        PreflightCheck::new(
            "loop_devices",
            "pass",
            "loop devices are available",
            None,
            None,
        )
    } else {
        PreflightCheck::new(
            "loop_devices",
            "warn",
            "/dev/loop-control is missing",
            Some("load the loop module or expose loop devices"),
            Some("quota-backed workspace disks are unavailable"),
        )
    }
}

const MIN_STATE_FREE_BYTES: u64 = 1024 * 1024 * 1024;
const WARN_STATE_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

fn human_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = value as f64;
    let mut unit = 0usize;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} {}", UNITS[unit])
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn state_dir_check(state_dir: &Path) -> PreflightCheck {
    match std::fs::create_dir_all(state_dir) {
        Ok(()) => match tempfile_check(state_dir) {
            Ok(()) => match crate::fsutil::free_bytes(state_dir) {
                Ok(free) if free < MIN_STATE_FREE_BYTES => PreflightCheck::new(
                    "state_dir",
                    "fail",
                    format!(
                        "{} has {} free, below the required {}",
                        state_dir.display(),
                        human_bytes(free),
                        human_bytes(MIN_STATE_FREE_BYTES)
                    ),
                    Some("free disk space on the state filesystem"),
                    Some("a rootfs bootstrap cannot fit"),
                ),
                Ok(free) if free < WARN_STATE_FREE_BYTES => PreflightCheck::new(
                    "state_dir",
                    "warn",
                    format!(
                        "{} is writable with {} free of {} recommended",
                        state_dir.display(),
                        human_bytes(free),
                        human_bytes(WARN_STATE_FREE_BYTES)
                    ),
                    Some("free disk space on the state filesystem"),
                    None,
                ),
                Ok(free) => PreflightCheck::new(
                    "state_dir",
                    "pass",
                    format!(
                        "{} is writable with {} free",
                        state_dir.display(),
                        human_bytes(free)
                    ),
                    None,
                    None,
                ),
                Err(error) => PreflightCheck::new(
                    "state_dir",
                    "warn",
                    format!(
                        "{} is writable but free space is unknown: {error:#}",
                        state_dir.display()
                    ),
                    None,
                    None,
                ),
            },
            Err(error) => PreflightCheck::new(
                "state_dir",
                "fail",
                format!("{} is not writable: {error}", state_dir.display()),
                Some("choose a writable state_dir"),
                Some("the daemon cannot persist state"),
            ),
        },
        Err(error) => PreflightCheck::new(
            "state_dir",
            "fail",
            format!("cannot create {}: {error}", state_dir.display()),
            Some("choose a writable state_dir"),
            Some("the daemon cannot persist state"),
        ),
    }
}

fn socket_access(socket: &Path) -> PreflightCheck {
    if unsafe { libc::geteuid() } == 0 {
        return PreflightCheck::new("socket_access", "pass", "running as root", None, None);
    }
    match std::fs::metadata(socket) {
        Ok(metadata) => {
            use std::os::unix::fs::MetadataExt;
            let mode = metadata.mode() & 0o777;
            PreflightCheck::new(
                "socket_access",
                "warn",
                format!("socket {} has mode {:o}", socket.display(), mode),
                Some("root clients work; group access needs the socket group configured"),
                Some("non-root clients may not connect"),
            )
        }
        Err(_) => PreflightCheck::new(
            "socket_access",
            "warn",
            "the daemon socket does not exist yet",
            Some("start the daemon as root"),
            None,
        ),
    }
}

pub(crate) fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .map(|path| path.join(name))
                .any(|candidate| candidate.is_file())
        })
        .unwrap_or(false)
}

fn tool(check: &str, binaries: &[&str], remediation: &str) -> PreflightCheck {
    let missing = binaries
        .iter()
        .filter(|name| !command_exists(name))
        .copied()
        .collect::<Vec<_>>();
    if missing.is_empty() {
        PreflightCheck::new(
            check,
            "pass",
            format!("{binaries:?} are available"),
            None,
            None,
        )
    } else {
        PreflightCheck::new(
            check,
            "fail",
            format!("missing: {}", missing.join(", ")),
            Some(remediation),
            Some("the lifecycle cannot run"),
        )
    }
}

fn optional_tool(check: &str, binaries: &[&str], remediation: &str) -> PreflightCheck {
    let missing = binaries
        .iter()
        .filter(|name| !command_exists(name))
        .copied()
        .collect::<Vec<_>>();
    if missing.is_empty() {
        PreflightCheck::new(
            check,
            "pass",
            format!("{binaries:?} are available"),
            None,
            None,
        )
    } else {
        PreflightCheck::new(
            check,
            "warn",
            format!("missing: {}", missing.join(", ")),
            Some(remediation),
            Some("only the debootstrap bootstrap method is unavailable"),
        )
    }
}

fn tempfile_check(directory: &Path) -> std::io::Result<()> {
    let path = directory.join(format!(".preflight-{}", std::process::id()));
    std::fs::write(&path, b"ok")?;
    std::fs::remove_file(path)
}

fn parse_kernel(release: &str) -> Option<(u64, u64)> {
    let mut parts = release.split(['.', '-']);
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

#[cfg(test)]
#[path = "../../tests/src/doctor/preflight.rs"]
mod tests;
