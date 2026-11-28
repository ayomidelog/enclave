use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum RuntimeCommands {
    Install(RuntimeInstallArgs),
    List(RuntimeListArgs),
    Use(RuntimeUseArgs),
    Remove(RuntimeRemoveArgs),
    Verify(RuntimeVerifyArgs),
    Upgrade(RuntimeUpgradeArgs),
    Path(RuntimePathArgs),
}

#[derive(Args, Debug)]
pub struct RuntimeInstallArgs {
    /// Exact version, for example 2.5.0.
    #[arg(long)]
    pub version: Option<String>,
    /// Release channel used when --version is omitted.
    #[arg(long, default_value = "stable", value_parser = ["stable", "next"])]
    pub channel: String,
    /// Installation prefix. Defaults to $ENCLAVE_RUNTIME_PREFIX or ~/.enclave.
    #[arg(long)]
    pub prefix: Option<std::path::PathBuf>,
    /// Install from a local archive or binary instead of GitHub Releases.
    #[arg(long, value_name = "PATH")]
    pub from: Option<std::path::PathBuf>,
    /// Replace an existing install of the same version.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct RuntimeListArgs {
    #[arg(long)]
    pub prefix: Option<std::path::PathBuf>,
}

#[derive(Args, Debug)]
pub struct RuntimeVerifyArgs {
    #[arg(long)]
    pub prefix: Option<std::path::PathBuf>,
}

#[derive(Args, Debug)]
pub struct RuntimePathArgs {
    #[arg(long)]
    pub prefix: Option<std::path::PathBuf>,
}

#[derive(Args, Debug)]
pub struct RuntimeUseArgs {
    pub version: String,
    #[arg(long)]
    pub prefix: Option<std::path::PathBuf>,
}

#[derive(Args, Debug)]
pub struct RuntimeRemoveArgs {
    pub version: String,
    #[arg(long)]
    pub prefix: Option<std::path::PathBuf>,
    /// Remove even when it is the current version.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct RuntimeUpgradeArgs {
    #[arg(long, default_value = "stable", value_parser = ["stable", "next"])]
    pub channel: String,
    #[arg(long)]
    pub prefix: Option<std::path::PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
}
