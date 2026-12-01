use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum ConfigCommands {
    Show(ConfigShowArgs),
}

#[derive(Args, Debug)]
pub struct ConfigShowArgs {
    #[arg(long, default_value_t = false)]
    pub effective: bool,
}
