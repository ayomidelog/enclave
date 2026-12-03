use std::path::PathBuf;

use clap::Args;

use super::common::parse_non_empty_arg;
use super::{default_pid_file_arg, default_state_dir_arg};

#[derive(Args, Debug)]
pub struct DrainArgs {
    /// How long to wait for in-flight lifecycle operations.
    #[arg(long, default_value_t = 30_000, value_name = "MS")]
    pub timeout_ms: u64,
    /// Request cancellation of in-flight operations before waiting.
    #[arg(long)]
    pub cancel: bool,
}

#[derive(Args, Debug)]
pub struct RunArgs {
    #[arg(long, value_name = "PATH", default_value_os_t = default_state_dir_arg())]
    pub state_dir: PathBuf,
    #[arg(long, value_name = "PATH", default_value_os_t = default_pid_file_arg())]
    pub pid_file: PathBuf,
    #[arg(long, default_value = "debootstrap")]
    pub debootstrap_binary: String,
    #[arg(long, value_parser = parse_non_empty_arg, value_name = "PROFILE")]
    pub workspace_apparmor_profile: Option<String>,
    #[arg(long, value_parser = parse_non_empty_arg, value_name = "LABEL")]
    pub workspace_selinux_label: Option<String>,
    #[arg(long, value_name = "SECONDS")]
    pub idle_stop_after_secs: Option<u64>,
    #[arg(long, value_name = "SECONDS")]
    pub destroy_after_secs: Option<u64>,
    #[arg(long, value_name = "PERCENT")]
    pub default_workspace_cpu_percent: Option<f64>,
    #[arg(long, value_name = "COUNT")]
    pub default_workspace_max_processes: Option<u64>,
    #[arg(long, default_value_t = 1024, value_name = "COUNT")]
    pub task_count_threshold: u64,
    #[arg(long, default_value_t = 32, value_name = "COUNT")]
    pub detached_process_threshold: u64,
    #[arg(long, value_name = "COUNT")]
    pub max_running_workspaces: Option<usize>,
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    pub sweep_interval_secs: u64,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub sweep_enabled: bool,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub evict_idle: bool,
    /// Create a fresh state directory for this daemon and remove it on stop.
    #[arg(long)]
    pub ephemeral: bool,
    /// Group allowed to connect to the Unix socket.
    #[arg(long, value_parser = parse_non_empty_arg, value_name = "GROUP")]
    pub socket_group: Option<String>,
    /// Serve opt-in Prometheus metrics on GET /v1/metrics.
    #[arg(long)]
    pub metrics_enabled: bool,
    /// Rotate the audit log once the active file grows past this many bytes.
    #[arg(long, default_value_t = crate::audit::DEFAULT_ROTATE_BYTES, value_name = "BYTES")]
    pub audit_max_bytes: u64,
    /// How many rotated audit segments to keep per chain.
    #[arg(long, default_value_t = crate::audit::DEFAULT_RETAIN_FILES, value_name = "COUNT")]
    pub audit_retain_files: usize,
    /// State-disk usage percent past which the sweeper keeps one snapshot per
    /// workspace; 0 disables the guard.
    #[arg(long, default_value_t = 90, value_name = "PERCENT")]
    pub snapshot_high_water_percent: u8,
    /// Let workspaces reach host-local addresses and the metadata endpoint.
    #[arg(long)]
    pub allow_host_local: bool,
    #[command(flatten)]
    pub tls: super::TlsServerArgs,
}

#[derive(Args, Debug)]
pub struct StartArgs {
    #[arg(long, value_name = "PATH", default_value_os_t = default_state_dir_arg())]
    pub state_dir: PathBuf,
    #[arg(long, value_name = "PATH", default_value_os_t = default_pid_file_arg())]
    pub pid_file: PathBuf,
    #[arg(long, default_value = "debootstrap")]
    pub debootstrap_binary: String,
    #[arg(long, default_value_t = 5)]
    pub wait_secs: u64,
    #[arg(long, value_parser = parse_non_empty_arg, value_name = "PROFILE")]
    pub workspace_apparmor_profile: Option<String>,
    #[arg(long, value_parser = parse_non_empty_arg, value_name = "LABEL")]
    pub workspace_selinux_label: Option<String>,
    #[arg(long, value_name = "SECONDS")]
    pub idle_stop_after_secs: Option<u64>,
    #[arg(long, value_name = "SECONDS")]
    pub destroy_after_secs: Option<u64>,
    #[arg(long, value_name = "PERCENT")]
    pub default_workspace_cpu_percent: Option<f64>,
    #[arg(long, value_name = "COUNT")]
    pub default_workspace_max_processes: Option<u64>,
    #[arg(long, default_value_t = 1024, value_name = "COUNT")]
    pub task_count_threshold: u64,
    #[arg(long, default_value_t = 32, value_name = "COUNT")]
    pub detached_process_threshold: u64,
    #[arg(long, value_name = "COUNT")]
    pub max_running_workspaces: Option<usize>,
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    pub sweep_interval_secs: u64,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub sweep_enabled: bool,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub evict_idle: bool,
    /// Create a fresh state directory for this daemon and remove it on stop.
    #[arg(long)]
    pub ephemeral: bool,
    /// Group allowed to connect to the Unix socket.
    #[arg(long, value_parser = parse_non_empty_arg, value_name = "GROUP")]
    pub socket_group: Option<String>,
    /// Serve opt-in Prometheus metrics on GET /v1/metrics.
    #[arg(long)]
    pub metrics_enabled: bool,
    /// Rotate the audit log once the active file grows past this many bytes.
    #[arg(long, default_value_t = crate::audit::DEFAULT_ROTATE_BYTES, value_name = "BYTES")]
    pub audit_max_bytes: u64,
    /// How many rotated audit segments to keep per chain.
    #[arg(long, default_value_t = crate::audit::DEFAULT_RETAIN_FILES, value_name = "COUNT")]
    pub audit_retain_files: usize,
    /// State-disk usage percent past which the sweeper keeps one snapshot per
    /// workspace; 0 disables the guard.
    #[arg(long, default_value_t = 90, value_name = "PERCENT")]
    pub snapshot_high_water_percent: u8,
    /// Let workspaces reach host-local addresses and the metadata endpoint.
    #[arg(long)]
    pub allow_host_local: bool,
    #[command(flatten)]
    pub tls: super::TlsServerArgs,
}
