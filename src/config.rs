use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FileConfig {
    pub socket: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub pid_file: Option<PathBuf>,
    pub debootstrap_binary: Option<String>,
    pub workspace_apparmor_profile: Option<String>,
    pub workspace_selinux_label: Option<String>,
    pub suite: Option<String>,
    pub mirror: Option<String>,
    pub wait_secs: Option<u64>,
    pub bootstrap_method: Option<String>,
    /// Stop an idle workspace after this many seconds. Zero disables idle stops.
    pub idle_stop_after_secs: Option<u64>,
    /// Destroy a stopped workspace after this many seconds. Zero keeps it.
    pub destroy_after_secs: Option<u64>,
    /// Default CPU share for a workspace that does not declare one.
    pub default_workspace_cpu_percent: Option<f64>,
    /// Default process cap for a workspace that does not declare one.
    pub default_workspace_max_processes: Option<u64>,
    pub task_count_threshold: Option<u64>,
    pub detached_process_threshold: Option<u64>,
    /// Most workspace runtimes that may be running across the daemon.
    pub max_running_workspaces: Option<usize>,
    /// How often the daemon checks idle and destroy policy.
    pub sweep_interval_secs: Option<u64>,
    /// Whether the activity sweep runs.
    pub sweep_enabled: Option<bool>,
    /// Whether idle policy is enforced or only reported by doctor.
    pub evict_idle: Option<bool>,
    /// Group allowed to connect to the daemon socket.
    pub socket_group: Option<String>,
    /// Serve opt-in Prometheus metrics on GET /v1/metrics.
    pub metrics_enabled: Option<bool>,
    /// Rotate the audit log once the active file grows past this many bytes.
    pub audit_max_bytes: Option<u64>,
    /// How many rotated audit segments to keep per chain.
    pub audit_retain_files: Option<usize>,
    /// State-disk usage percent past which the sweeper keeps one snapshot per
    /// workspace; 0 disables the guard.
    pub snapshot_high_water_percent: Option<u8>,
    /// Let workspaces reach host-local addresses and the metadata endpoint.
    pub allow_host_local: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProjectConfig {
    pub connection: Option<ConnectionSection>,
    pub project: Option<ProjectSection>,
    pub defaults: Option<DefaultsSection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConnectionSection {
    pub socket: Option<PathBuf>,
    pub mode: Option<String>,
    pub autostart: Option<bool>,
    pub runtime: Option<String>,
    pub ssh_socket: Option<PathBuf>,
    pub ssh_identity: Option<PathBuf>,
    pub ssh_options: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProjectSection {
    pub name: Option<String>,
    pub id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DefaultsSection {
    pub sandbox: Option<String>,
    pub template: Option<String>,
}

/// A connection resolved through every layer, with provenance.
#[derive(Debug, Clone)]
pub struct ResolvedConnection {
    pub socket: PathBuf,
    pub socket_source: &'static str,
    pub autostart: bool,
    pub autostart_source: &'static str,
    pub project: Option<String>,
    pub project_source: Option<&'static str>,
    pub mode: Option<String>,
    pub runtime: Option<String>,
    pub default_sandbox: Option<String>,
    pub default_template: Option<String>,
}

/// Resolve the connection from flags, environment, project file, and user config.
///
/// Precedence is explicit flag, then `ENCLAVE_SOCKET`, then the project file,
/// then the user config file, then the built-in default. An explicit socket
/// beats a configured mode; a mode of `ephemeral` or `remote` is refused with
/// the command that actually provides it, because neither can be a plain
/// socket path.
pub fn resolve_connection(
    socket_flag: Option<PathBuf>,
    start_daemon_flag: bool,
    project_config: Option<&ProjectConfig>,
    user_socket: Option<&PathBuf>,
) -> Result<ResolvedConnection> {
    let connection = project_config.and_then(|config| config.connection.as_ref());
    let mode = connection
        .and_then(|connection| connection.mode.as_deref())
        .map(str::trim)
        .filter(|mode| !mode.is_empty());
    if let Some(mode) = mode {
        match mode {
            "system" | "user" => {}
            "ephemeral" => anyhow::bail!(
                "connection.mode 'ephemeral' is a daemon mode, not a connection: start one with `enclave daemon start --ephemeral`"
            ),
            "remote" => anyhow::bail!(
                "connection.mode 'remote' needs TLS flags: connect with `--tls-address` instead"
            ),
            mode if mode.starts_with("ssh://") => {
                enclave_client::ssh::parse_ssh_url(mode).map(|_| ())?
            }
            _ => anyhow::bail!(
                "connection.mode must be one of system, user, ephemeral, remote, or ssh://destination, got '{mode}'"
            ),
        }
    }
    if let Some(range) = connection.and_then(|connection| connection.runtime.as_deref()) {
        let required = semver::VersionReq::parse(range)
            .with_context(|| format!("connection.runtime '{range}' is not a version range"))?;
        let current = semver::Version::parse(env!("CARGO_PKG_VERSION"))
            .context("release version is not valid semver")?;
        if !required.matches(&current) {
            anyhow::bail!(
                "enclave.toml requires runtime '{range}' but this is {current}; install a matching runtime with `enclave runtime install`"
            );
        }
    }
    let (socket, socket_source) = match socket_flag {
        Some(socket) => (socket, "flag --socket"),
        None => match env::var("ENCLAVE_SOCKET")
            .ok()
            .filter(|value| !value.is_empty())
        {
            Some(socket) => (PathBuf::from(socket), "env ENCLAVE_SOCKET"),
            None => match connection.and_then(|connection| connection.socket.clone()) {
                Some(socket) => (socket, "enclave.toml connection.socket"),
                None => match mode {
                    Some("user") => (user_socket_path(), "enclave.toml connection.mode"),
                    _ => match user_socket {
                        Some(socket) => (socket.clone(), "user config.toml"),
                        None => (crate::paths::default_socket_path(), "default"),
                    },
                },
            },
        },
    };
    let autostart = start_daemon_flag
        || connection
            .and_then(|connection| connection.autostart)
            .unwrap_or(false);
    let autostart_source = if start_daemon_flag {
        "flag --start-daemon"
    } else if connection.and_then(|connection| connection.autostart) == Some(true) {
        "enclave.toml connection.autostart"
    } else {
        "default"
    };
    let section = project_config.and_then(|config| config.project.as_ref());
    match (
        section.and_then(|s| s.id.as_ref()),
        section.and_then(|s| s.name.as_ref()),
    ) {
        (Some(id), Some(name)) if id != name => {
            anyhow::bail!("project.id '{id}' and project.name '{name}' disagree; keep one")
        }
        _ => {}
    }
    let project = section.and_then(|section| section.id.clone().or_else(|| section.name.clone()));
    let project_source = project.as_ref().map(|_| "enclave.toml [project]");
    let defaults = project_config.and_then(|config| config.defaults.as_ref());
    Ok(ResolvedConnection {
        socket,
        socket_source,
        autostart,
        autostart_source,
        project,
        project_source,
        mode: mode.map(str::to_string),
        runtime: connection.and_then(|connection| connection.runtime.clone()),
        default_sandbox: defaults.and_then(|defaults| defaults.sandbox.clone()),
        default_template: defaults.and_then(|defaults| defaults.template.clone()),
    })
}

fn user_socket_path() -> PathBuf {
    if let Ok(runtime) = env::var("XDG_RUNTIME_DIR") {
        if !runtime.is_empty() {
            return PathBuf::from(runtime).join("enclave/manager.sock");
        }
    }
    PathBuf::from(format!("/run/user/{}/enclave/manager.sock", unsafe {
        libc::geteuid()
    }))
}

pub const PROJECT_CONFIG_NAME: &str = "enclave.toml";

pub fn find_project_config(start_dir: &Path) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(directory) = current {
        let candidate = directory.join(PROJECT_CONFIG_NAME);
        if candidate.is_file() {
            return Some(candidate);
        }
        current = directory.parent();
    }
    None
}

pub fn load_project_config(path: &Path) -> Result<ProjectConfig> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

pub fn load_config(explicit_path: Option<&Path>) -> Result<FileConfig> {
    let Some(path) = resolve_config_path(explicit_path) else {
        return Ok(FileConfig::default());
    };

    if !path.exists() {
        if explicit_path.is_some() {
            anyhow::bail!(
                "config file not found at {} (specified via --config)",
                path.display()
            );
        }
        return Ok(FileConfig::default());
    }

    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read config {}", path.display()))?;
    let parsed: FileConfig = toml::from_str(&raw)
        .with_context(|| format!("failed to parse config {}", path.display()))?;
    // The context names the file only. Naming a field here would be wrong for most
    // of what this validates: the AppArmor and SELinux labels are rejected by the
    // same call, and the inner error already names the field it is about.
    validate_file_config(&parsed)
        .with_context(|| format!("invalid values in config {}", path.display()))?;
    Ok(parsed)
}

fn validate_file_config(config: &FileConfig) -> Result<()> {
    for (label, value) in [
        (
            "workspace_apparmor_profile",
            config.workspace_apparmor_profile.as_deref(),
        ),
        (
            "workspace_selinux_label",
            config.workspace_selinux_label.as_deref(),
        ),
    ] {
        if let Some(value) = value {
            if value.trim().is_empty() || value.chars().any(char::is_control) {
                anyhow::bail!("{label} must be a non-empty label without control characters");
            }
        }
    }

    let suite = config
        .suite
        .as_deref()
        .unwrap_or(crate::sandbox::DEFAULT_DEBIAN_SUITE);
    let mirror = config
        .mirror
        .as_deref()
        .unwrap_or(crate::sandbox::DEFAULT_DEBIAN_MIRROR);
    crate::sandbox::validate_debootstrap_inputs(suite, mirror)?;
    if let Some(cpu_percent) = config.default_workspace_cpu_percent {
        crate::resource_limits::validate_cpu_percent(cpu_percent)?;
    }
    if config.default_workspace_max_processes == Some(0) {
        anyhow::bail!("default_workspace_max_processes must be greater than 0");
    }
    if config.task_count_threshold == Some(0) {
        anyhow::bail!("task_count_threshold must be greater than 0");
    }
    if config.max_running_workspaces == Some(0) {
        anyhow::bail!("max_running_workspaces must be greater than 0");
    }
    if config.sweep_interval_secs == Some(0) {
        anyhow::bail!("sweep_interval_secs must be greater than 0");
    }
    Ok(())
}

pub(crate) fn resolve_config_path(explicit_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit_path {
        return Some(path.to_path_buf());
    }
    if let Ok(config_home) = env::var("XDG_CONFIG_HOME") {
        return Some(
            PathBuf::from(config_home)
                .join("enclave")
                .join("config.toml"),
        );
    }
    if let Ok(home) = env::var("HOME") {
        return Some(
            PathBuf::from(home)
                .join(".config")
                .join("enclave")
                .join("config.toml"),
        );
    }
    None
}

#[cfg(test)]
#[path = "../tests/src/config.rs"]
mod tests;
