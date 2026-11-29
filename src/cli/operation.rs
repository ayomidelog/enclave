use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum OperationCommands {
    /// List lifecycle operations from the durable journal.
    List(OperationListArgs),
    /// Show one operation.
    Show(OperationIdArgs),
    /// Wait for one operation to become terminal.
    Wait(OperationWaitArgs),
    /// Request cooperative cancellation of a running operation.
    Cancel(OperationIdArgs),
}

#[derive(Args, Debug)]
pub struct OperationListArgs {
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
    #[arg(long)]
    pub kind: Option<String>,
    #[arg(long)]
    pub state: Option<String>,
    #[arg(long)]
    pub target: Option<String>,
}

#[derive(Args, Debug)]
pub struct OperationIdArgs {
    pub operation_id: String,
}

#[derive(Args, Debug)]
pub struct OperationWaitArgs {
    pub operation_id: String,
    #[arg(long, default_value_t = 30_000)]
    pub timeout_ms: u64,
}
