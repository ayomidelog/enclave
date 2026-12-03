use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum AuditCommands {
    List(AuditListArgs),
    Export(AuditExportArgs),
    Verify,
}

#[derive(Args, Debug)]
pub struct AuditListArgs {
    #[arg(long)]
    pub since: Option<u64>,
    #[arg(long)]
    pub action: Option<String>,
    #[arg(long)]
    pub actor: Option<u32>,
    #[arg(long)]
    pub operation_id: Option<String>,
}

#[derive(Args, Debug)]
pub struct AuditExportArgs {
    #[arg(long)]
    pub since: Option<u64>,
    #[arg(long)]
    pub action: Option<String>,
    #[arg(long)]
    pub actor: Option<u32>,
    #[arg(long)]
    pub operation_id: Option<String>,
    #[arg(long)]
    pub output: Option<PathBuf>,
}
