use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum PluginCommands {
    List,
    Install(PluginInstallArgs),
    Enable(PluginNameArgs),
    Disable(PluginNameArgs),
    Logs(PluginLogsArgs),
    Permissions(PluginNameArgs),
    Config(PluginConfigArgs),
    Key {
        #[command(subcommand)]
        command: PluginKeyCommands,
    },
    Validate(PluginValidateArgs),
    Digest(PluginValidateArgs),
    /// List the CLI commands contributed by enabled plugins.
    Commands,
}

#[derive(Subcommand, Debug)]
pub enum PluginKeyCommands {
    List,
    Remove(PluginKeyNameArgs),
}

#[derive(Args, Debug)]
pub struct PluginInstallArgs {
    pub source: String,
}

#[derive(Args, Debug)]
pub struct PluginNameArgs {
    pub name: String,
}

#[derive(Args, Debug)]
pub struct PluginConfigArgs {
    pub name: String,
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct PluginKeyNameArgs {
    pub name: String,
}

#[derive(Args, Debug)]
pub struct PluginLogsArgs {
    pub name: String,
    #[arg(long, default_value_t = 200)]
    pub tail: usize,
}

#[derive(Args, Debug)]
pub struct PluginValidateArgs {
    pub path: PathBuf,
}
