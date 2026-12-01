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
    Key {
        #[command(subcommand)]
        command: PluginKeyCommands,
    },
    Validate(PluginValidateArgs),
    Digest(PluginValidateArgs),
}

#[derive(Subcommand, Debug)]
pub enum PluginKeyCommands {
    List,
    Remove(PluginKeyNameArgs),
}

#[derive(Args, Debug)]
pub struct PluginInstallArgs {
    pub source: PathBuf,
}

#[derive(Args, Debug)]
pub struct PluginNameArgs {
    pub name: String,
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
