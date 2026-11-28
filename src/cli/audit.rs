use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum AuditCommands {
    List(AuditListArgs),
    Verify,
}

#[derive(Args, Debug)]
pub struct AuditListArgs {
    #[arg(long)]
    pub since: Option<u64>,
    #[arg(long)]
    pub action: Option<String>,
}
