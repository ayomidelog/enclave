use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum ServiceCommands {
    Install(ServiceInstallArgs),
    Uninstall,
    Start,
    Stop,
    Restart,
    Status,
    Logs(ServiceLogsArgs),
    PrintUnit(ServicePrintUnitArgs),
    SetupAccess(ServiceAccessArgs),
}

#[derive(Args, Debug)]
pub struct ServiceInstallArgs {
    #[arg(long, default_value_t = true)]
    pub systemd: bool,
    #[arg(long)]
    pub binary: Option<PathBuf>,
    #[arg(long, default_value = "/var/lib/enclave")]
    pub state_dir: PathBuf,
    #[arg(long, default_value = "/run/enclave/manager.sock")]
    pub socket: PathBuf,
    #[arg(long)]
    pub no_enable: bool,
    #[arg(long)]
    pub no_start: bool,
    /// Group allowed to connect to the socket.
    #[arg(long)]
    pub socket_group: Option<String>,
    /// Install a socket unit so the first client connection starts the daemon.
    #[arg(long)]
    pub socket_activation: bool,
}

#[derive(Args, Debug)]
pub struct ServiceLogsArgs {
    #[arg(long, default_value_t = 100)]
    pub lines: usize,
    #[arg(long)]
    pub follow: bool,
}

#[derive(Args, Debug)]
pub struct ServicePrintUnitArgs {
    #[arg(long, default_value = "/usr/local/bin/enclave")]
    pub binary: PathBuf,
    #[arg(long, default_value = "/var/lib/enclave")]
    pub state_dir: PathBuf,
    #[arg(long, default_value = "/run/enclave/manager.sock")]
    pub socket: PathBuf,
    #[arg(long)]
    pub socket_group: Option<String>,
}

#[derive(Args, Debug)]
pub struct ServiceAccessArgs {
    #[arg(long, default_value = "enclave")]
    pub group: String,
    #[arg(long)]
    pub user: Option<String>,
}
