use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum PluginCommands {
    List,
    Validate(PluginValidateArgs),
}

#[derive(Args, Debug)]
pub struct PluginValidateArgs {
    pub path: PathBuf,
}
