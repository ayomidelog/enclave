use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum ProjectCommands {
    Create(ProjectNameArgs),
    List,
    Show(ProjectNameArgs),
    Start(ProjectNameArgs),
    Shutdown(ProjectShutdownArgs),
    Destroy(ProjectNameArgs),
    /// Manage projects inside one shared daemon.
    #[command(subcommand)]
    Shared(SharedProjectCommands),
}

#[derive(Subcommand, Debug)]
pub enum SharedProjectCommands {
    Create(SharedProjectCreateArgs),
    List,
    Show(ProjectNameArgs),
    Remove(ProjectNameArgs),
    SetRole(SharedProjectRoleArgs),
    RemoveRole(SharedProjectMemberArgs),
    Usage(SharedProjectUsageArgs),
    GetCeiling(ProjectNameArgs),
    SetCeiling(SharedProjectCeilingArgs),
}

#[derive(Args, Debug)]
pub struct SharedProjectCeilingArgs {
    #[arg(value_parser = crate::cli::common::parse_entity_name)]
    pub name: String,
    #[arg(long, value_name = "PRESET")]
    pub deny_preset: Vec<String>,
    #[arg(long)]
    pub deny_default_allow: bool,
    /// Allow-ceiling domains (repeatable).
    #[arg(long)]
    pub allow_domains: Vec<String>,
    /// Allow-ceiling CIDRs (repeatable).
    #[arg(long)]
    pub allow_cidrs: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ProjectNameArgs {
    pub name: String,
}

#[derive(Args, Debug)]
pub struct SharedProjectUsageArgs {
    pub name: String,
    /// Show usage history instead of the current snapshot.
    #[arg(long)]
    pub history: bool,
    /// History range start (RFC 3339). Defaults to 24h before --to.
    #[arg(long, value_name = "RFC3339")]
    pub from: Option<String>,
    /// History range end (RFC 3339). Defaults to now.
    #[arg(long, value_name = "RFC3339")]
    pub to: Option<String>,
    /// Bucket samples: raw, minute, hour, day.
    #[arg(long, value_parser = ["raw", "minute", "hour", "day"], default_value = "hour")]
    pub granularity: String,
}

#[derive(Args, Debug)]
pub struct ProjectShutdownArgs {
    pub name: String,
    /// Stop workspaces, stop workspaces and the daemon, pause, or only report.
    #[arg(long, value_parser = ["stop", "down", "pause", "keep"], default_value = "stop")]
    pub mode: String,
    /// Overall budget for the shutdown.
    #[arg(long, default_value_t = 60_000, value_name = "MS")]
    pub timeout_ms: u64,
    /// Wait for the shutdown to finish instead of queueing it.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub wait: bool,
    /// Wait this long for a blocking project lease before failing.
    #[arg(long, value_name = "MS")]
    pub wait_for_leases_ms: Option<u64>,
}

#[derive(Args, Debug)]
pub struct SharedProjectCreateArgs {
    #[arg(value_parser = crate::cli::common::parse_entity_name)]
    pub name: String,
    #[arg(long, value_name = "COUNT")]
    pub max_workspaces: Option<usize>,
    #[arg(long, value_name = "COUNT")]
    pub max_running_workspaces: Option<usize>,
    #[arg(long, value_name = "COUNT")]
    pub max_requests_per_minute: Option<u64>,
    #[arg(long, value_name = "MIB")]
    pub max_memory_mb: Option<u64>,
    #[arg(long, value_name = "MIB")]
    pub max_disk_mb: Option<u64>,
    #[arg(long, value_name = "PERCENT")]
    pub max_cpu_percent: Option<f64>,
    #[arg(long, value_name = "COUNT")]
    pub max_processes: Option<u64>,
    #[arg(long, value_name = "COUNT")]
    pub max_snapshots: Option<usize>,
    #[arg(long, value_name = "COUNT")]
    pub max_templates: Option<usize>,
}

#[derive(Args, Debug)]
pub struct SharedProjectMemberArgs {
    #[arg(value_parser = crate::cli::common::parse_entity_name)]
    pub name: String,
    pub uid: u32,
}

#[derive(Args, Debug)]
pub struct SharedProjectRoleArgs {
    #[command(flatten)]
    pub member: SharedProjectMemberArgs,
    #[arg(value_parser = ["viewer", "operator", "admin"])]
    pub role: String,
}
