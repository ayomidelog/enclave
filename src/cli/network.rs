use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum NetworkCommands {
    /// Validate a network policy file without applying it.
    Validate(NetworkValidateArgs),
    /// Explain the decision a policy file makes for one request.
    Explain(NetworkExplainArgs),
    /// Opt a workspace into (or out of) monitor DNS.
    Monitor(NetworkMonitorArgs),
    /// Show decision log entries newest-first.
    Log(NetworkLogArgs),
    /// Show aggregate decision counts and top destinations.
    Summary(NetworkSummaryArgs),
}

#[derive(Args, Debug)]
pub struct NetworkValidateArgs {
    #[arg(long, value_name = "PATH")]
    pub file: std::path::PathBuf,
}

#[derive(Args, Debug)]
pub struct NetworkExplainArgs {
    #[arg(long, value_name = "PATH")]
    pub file: std::path::PathBuf,
    /// A domain name or a full URL to evaluate.
    pub target: String,
    #[arg(long)]
    pub method: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub ip: Option<std::net::IpAddr>,
    #[arg(long, value_parser = ["t1", "t2", "t3", "t4"])]
    pub tier: Option<String>,
}

#[derive(Args, Debug)]
pub struct NetworkMonitorArgs {
    pub sandbox: String,
    pub workspace: String,
    /// Enable or disable monitor DNS for the workspace.
    #[arg(value_parser = ["on", "off"])]
    pub state: String,
}

#[derive(Args, Debug)]
pub struct NetworkLogArgs {
    /// Only entries attributed to this workspace.
    pub workspace: Option<String>,
    #[arg(long)]
    pub sandbox: Option<String>,
    #[arg(long, value_parser = ["allow", "deny", "would_deny"])]
    pub verdict: Option<String>,
    /// Exact name or `*.suffix` pattern.
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub since_seq: Option<u64>,
    #[arg(long)]
    pub limit: Option<u64>,
}

#[derive(Args, Debug)]
pub struct NetworkSummaryArgs {
    /// Only entries attributed to this workspace.
    pub workspace: Option<String>,
    #[arg(long)]
    pub sandbox: Option<String>,
    /// How many top destinations to show.
    #[arg(long)]
    pub top: Option<u64>,
}
