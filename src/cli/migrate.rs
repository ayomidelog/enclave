use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum MigrateCommands {
    Check(MigrateCheckArgs),
}

#[derive(Args, Debug)]
pub struct MigrateCheckArgs {
    /// Only scan entries after this sequence number.
    #[arg(long)]
    pub since: Option<u64>,
}
