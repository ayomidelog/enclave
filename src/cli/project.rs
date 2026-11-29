use clap::{Args, Subcommand};

#[derive(Subcommand, Debug)]
pub enum ProjectCommands {
    Create(ProjectNameArgs),
    List,
    Show(ProjectNameArgs),
    Start(ProjectNameArgs),
    Shutdown(ProjectNameArgs),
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
    Usage(ProjectNameArgs),
}

#[derive(Args, Debug)]
pub struct ProjectNameArgs {
    pub name: String,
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
