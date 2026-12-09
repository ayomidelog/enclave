use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum ObservabilityCommands {
    Inspect(InspectArgs),
    Trace(TraceArgs),
    BugReport(BugReportArgs),
    Completions(CompletionsArgs),
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    #[arg(long)]
    pub no_redact: bool,
}

#[derive(Args, Debug)]
pub struct TraceArgs {
    pub operation_id: String,
}

#[derive(Args, Debug)]
pub struct LogsArgs {
    /// Operation whose structured log lines should be printed.
    #[arg(long)]
    pub operation: String,
}

#[derive(Args, Debug)]
pub struct BugReportArgs {
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct CompletionsArgs {
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}
