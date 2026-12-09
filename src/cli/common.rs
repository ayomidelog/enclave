use std::path::PathBuf;

use clap::Args;

use crate::resource_limits::validate_cpu_percent;
use crate::sandbox::{BootstrapMethod, DEFAULT_DEBIAN_MIRROR, DEFAULT_DEBIAN_SUITE};

#[derive(Args, Debug, Clone, Default)]
pub struct TlsServerArgs {
    /// Bind the TLS control listener on HOST:PORT. Peers authenticate with
    /// a client certificate, a bearer token, or either when both are set.
    #[arg(long, value_name = "HOST:PORT")]
    pub tls_bind: Option<String>,
    /// PEM server certificate chain for the TLS listener.
    #[arg(long, value_name = "PATH", requires = "tls_bind")]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for the TLS server certificate.
    #[arg(long, value_name = "PATH", requires = "tls_bind")]
    pub tls_key: Option<PathBuf>,
    /// PEM CA used to verify client certificates. Without it the listener
    /// is token-only and every connection needs a bearer token.
    #[arg(long, value_name = "PATH", requires = "tls_bind")]
    pub tls_client_ca: Option<PathBuf>,
    /// Map a client certificate common name to a UID: CN=UID.
    #[arg(long, value_name = "CN=UID", requires = "tls_bind", action = clap::ArgAction::Append)]
    pub tls_principal: Vec<String>,
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    #[arg(long)]
    pub repair: bool,
    /// Run the host preflight checklist instead of the daemon diagnostics.
    #[arg(long)]
    pub host: bool,
}

#[derive(Args, Debug)]
pub struct UpArgs {
    #[arg(long)]
    pub rebuild: bool,
    /// Skip a setup command whose result is already recorded for this sandbox.
    ///
    /// The recorded result is keyed on the sandbox definition, the base rootfs,
    /// the ordered command list, and the Enclave version, so any change to those
    /// makes the command run again.
    #[arg(long)]
    pub cache_setup: bool,
    /// Reconcile the sandbox only; do not create or start workspaces.
    #[arg(long)]
    pub sandbox_only: bool,
    /// Reconcile only these workspace names (comma separated).
    #[arg(long, value_name = "NAMES")]
    pub workspaces: Option<String>,
    /// Create selected workspaces without starting their runtimes.
    #[arg(long)]
    pub no_start_workspaces: bool,
}

#[derive(Args, Debug)]
pub struct RestartArgs {
    #[arg(long)]
    pub rebuild: bool,
    /// Skip a setup command whose result is already recorded for this sandbox.
    #[arg(long)]
    pub cache_setup: bool,
    /// Reconcile the sandbox only; do not create or start workspaces.
    #[arg(long)]
    pub sandbox_only: bool,
    /// Reconcile only these workspace names (comma separated).
    #[arg(long, value_name = "NAMES")]
    pub workspaces: Option<String>,
    /// Create selected workspaces without starting their runtimes.
    #[arg(long)]
    pub no_start_workspaces: bool,
}

#[derive(Args, Debug)]
pub struct CreateArgs {
    #[arg(value_parser = parse_entity_name)]
    pub name: String,
    #[arg(long, default_value = DEFAULT_DEBIAN_SUITE)]
    pub suite: String,
    #[arg(long, default_value = DEFAULT_DEBIAN_MIRROR)]
    pub mirror: String,
    #[arg(long, default_value = "debootstrap", value_parser = parse_bootstrap_method)]
    pub bootstrap_method: BootstrapMethod,
    /// Image reference for plugin bootstraps (e.g. an OCI image).
    #[arg(long, value_name = "REF")]
    pub image: Option<String>,
    #[arg(long)]
    pub memory_mb: Option<u64>,
    #[arg(long, value_parser = parse_cpu_percent_arg)]
    pub cpu_percent: Option<f64>,
    #[arg(long)]
    pub max_procs: Option<u64>,
    /// Total disk budget for the sandbox's workspaces in MiB.
    #[arg(long, value_name = "MIB")]
    pub disk_mb: Option<u64>,
    /// Maximum number of workspace runtimes this sandbox may run at once.
    #[arg(long, value_name = "COUNT")]
    pub max_running_workspaces: Option<usize>,
}

#[derive(Args, Debug)]
pub struct DestroyArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    /// Remove the registry record even when host resources could not be released
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

/// Change the resource limits of an existing sandbox.
///
/// Every field is optional and an omitted one is left alone, so raising the memory
/// limit does not disturb the disk budget and vice versa. A sandbox is a shared
/// root filesystem rather than an image, so its disk limit is the budget its
/// workspaces' allocations are measured against.
#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("target")
        .args([
            "memory_mb",
            "disk_mb",
            "max_procs",
            "max_running_workspaces",
            "no_memory_limit",
            "no_disk_budget",
            "no_max_running_workspaces",
        ])
        .required(true)
        .multiple(true)
))]
pub struct SandboxResizeArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    /// Aggregate memory limit for the sandbox in MiB. Omit to leave memory alone.
    #[arg(long, value_name = "MIB", conflicts_with = "no_memory_limit")]
    pub memory_mb: Option<u64>,
    /// Total disk budget for the sandbox's workspaces in MiB. Omit to leave it alone.
    #[arg(long, value_name = "MIB", conflicts_with = "no_disk_budget")]
    pub disk_mb: Option<u64>,
    /// Maximum aggregate processes in the sandbox. Omit to leave it alone.
    #[arg(long, value_name = "COUNT")]
    pub max_procs: Option<u64>,
    /// Maximum running workspaces. Omit to leave it alone.
    #[arg(long, value_name = "COUNT")]
    pub max_running_workspaces: Option<usize>,
    /// Remove the sandbox memory limit.
    #[arg(long)]
    pub no_memory_limit: bool,
    /// Remove the sandbox disk budget, so its workspaces may allocate any size.
    #[arg(long)]
    pub no_disk_budget: bool,
    /// Remove the sandbox's running-workspace cap.
    #[arg(long)]
    pub no_max_running_workspaces: bool,
}

#[derive(Args, Debug)]
pub struct WipeArgs {
    /// Remove registry records even when host resources could not be released
    #[arg(long, default_value_t = false)]
    pub force: bool,
    /// Wipe every project on the host instead of only the current one
    #[arg(long, default_value_t = false)]
    pub all: bool,
    /// Confirm a host-wide wipe; required together with --all
    #[arg(long, default_value_t = false)]
    pub yes_i_mean_all: bool,
}

pub(super) fn parse_bootstrap_method(s: &str) -> Result<BootstrapMethod, String> {
    s.parse::<BootstrapMethod>().map_err(|e| e.to_string())
}

pub(super) fn parse_cpu_percent_arg(s: &str) -> Result<f64, String> {
    let value = s
        .parse::<f64>()
        .map_err(|_| "cpu_percent must be a number".to_string())?;
    validate_cpu_percent(value).map_err(|err| err.to_string())?;
    Ok(value)
}

pub(super) const MAX_ENTITY_NAME_LEN: usize = 63;

pub(super) fn parse_non_empty_arg(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("value must not be empty".to_string());
    }
    if s.chars().any(char::is_control) {
        return Err("value must not contain control characters".to_string());
    }
    Ok(s.to_string())
}

/// A stored token's name, checked as a file-name component before it is used as
/// one.
pub(super) fn parse_token_name(s: &str) -> Result<String, String> {
    crate::auth::validate_token_name(s).map_err(|err| err.to_string())?;
    Ok(s.to_string())
}

/// A user id, checked as a directory name before it is used as one.
pub(super) fn parse_user_id_arg(s: &str) -> Result<String, String> {
    crate::auth::validate_user_id(s).map_err(|err| err.to_string())?;
    Ok(s.to_string())
}

pub(super) fn parse_entity_name(s: &str) -> Result<String, String> {
    if s.is_empty() || s.len() > MAX_ENTITY_NAME_LEN {
        return Err(format!("value must be 1-{MAX_ENTITY_NAME_LEN} characters"));
    }
    if s.chars().any(char::is_control) {
        return Err("value must not contain control characters".to_string());
    }
    let mut chars = s.chars();
    let first = chars
        .next()
        .ok_or_else(|| "value is required".to_string())?;
    if !first.is_ascii_alphanumeric() {
        return Err("value must start with an ASCII letter or digit".to_string());
    }
    if chars.any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        return Err("value may only contain ASCII letters, digits, '-' and '_'".to_string());
    }
    Ok(s.to_string())
}

pub(super) fn parse_shell_path(s: &str) -> Result<String, String> {
    if s.trim().is_empty() {
        return Err("shell path must not be empty".to_string());
    }
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("shell must be an absolute path without spaces or arguments".to_string());
    }
    if !s.starts_with('/') {
        return Err("shell must be an absolute path".to_string());
    }
    Ok(s.to_string())
}

#[derive(Args, Debug)]
pub struct PsArgs {
    #[arg(long)]
    pub local: bool,
    /// Include every process in each workspace, not just the workspace rows.
    #[arg(long)]
    pub processes: bool,
}

#[derive(Args, Debug)]
pub struct ValidateArgs {
    #[arg(long, value_name = "PATH")]
    pub file: Option<std::path::PathBuf>,
}
