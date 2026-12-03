use std::path::PathBuf;

use clap::Args;

use super::common::{
    parse_cpu_percent_arg, parse_entity_name, parse_non_empty_arg, parse_shell_path,
};
use super::default_snapshot_keep;

#[derive(Args, Debug)]
pub struct WorkspaceCreateArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox_id: String,
    #[arg(value_parser = parse_entity_name)]
    pub name: String,
    #[arg(long)]
    pub cpu_seconds: Option<u64>,
    #[arg(long, value_parser = parse_cpu_percent_arg)]
    pub cpu_percent: Option<f64>,
    #[arg(long)]
    pub memory_mb: Option<u64>,
    #[arg(long)]
    pub max_procs: Option<u64>,
    #[arg(long)]
    pub max_open_files: Option<u64>,
    #[arg(long)]
    pub disk_mb: Option<u64>,
    /// Network preset: internet, none, loopback-only, or internet-no-lan.
    #[arg(long)]
    pub network: Option<String>,
}

#[derive(clap::Args, Debug)]
pub struct WorkspaceCloneArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(long = "as", value_parser = parse_entity_name)]
    pub new_name: String,
    #[arg(long)]
    pub from_snapshot: Option<String>,
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    pub count: u32,
    /// Run the workspace's /home/.enclave/quiesce hook before snapshotting.
    #[arg(long)]
    pub quiesce: bool,
    /// Keep successful clones when a fan-out clone fails partway.
    #[arg(long)]
    pub keep_partial: bool,
    #[arg(long)]
    pub cpu_seconds: Option<u64>,
    #[arg(long, value_parser = parse_cpu_percent_arg)]
    pub cpu_percent: Option<f64>,
    #[arg(long)]
    pub memory_mb: Option<u64>,
    #[arg(long)]
    pub max_procs: Option<u64>,
    #[arg(long)]
    pub max_open_files: Option<u64>,
    #[arg(long)]
    pub disk_mb: Option<u64>,
}

/// Change a workspace's disk allocation, its memory limit, or both.
///
/// Each target is an absolute size in MiB, not a delta, and an omitted one is left
/// alone. Both can be raised or lowered.
///
/// The two limits are applied differently, because they are different things. Memory
/// is a cgroup value, so it is written to the running runtime and a workspace that is
/// already running is not interrupted for it. Disk is an image and the filesystem
/// inside it, which can only be resized with the workspace stopped, so a disk change
/// stops the workspace and starts it again through the normal lifecycle. Asking for
/// both does one stop rather than two.
///
/// A shrink is refused before anything is written when the filesystem holds more data
/// than the target, and the message names the smallest allocation that would work.
#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("target")
        .args(["disk_mb", "memory_mb", "no_memory_limit"])
        .required(true)
        .multiple(true)
))]
pub struct WorkspaceResizeArgs {
    /// The sandbox the workspace is in.
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    /// The workspace to resize, by id or name.
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    /// Target disk allocation in MiB. Omit to leave the disk alone.
    #[arg(long, value_name = "MIB")]
    pub disk_mb: Option<u64>,
    /// Target memory limit in MiB. Omit to leave memory alone.
    #[arg(long, value_name = "MIB", conflicts_with = "no_memory_limit")]
    pub memory_mb: Option<u64>,
    /// Remove the memory limit, leaving the workspace bounded only by the host.
    ///
    /// Spelled as its own flag rather than as a size, because a size of zero is a
    /// mistake rather than a request to remove the limit and is refused as one.
    #[arg(long)]
    pub no_memory_limit: bool,
}

#[derive(Args, Debug)]
pub struct WorkspaceCpArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(value_parser = parse_non_empty_arg)]
    pub src: String,
    #[arg(value_parser = parse_non_empty_arg)]
    pub dst: String,
    #[arg(long, default_value_t = false)]
    pub progress: bool,
    #[arg(long, default_value_t = false)]
    pub gzip: bool,
    #[arg(long, default_value_t = false)]
    pub overwrite: bool,
    #[arg(long, default_value_t = false)]
    pub no_recursive: bool,
    #[arg(long, default_value_t = false)]
    pub no_preserve_mode: bool,
}

#[derive(Args, Debug)]
pub struct WorkspaceListArgs {
    #[arg(long, value_parser = parse_entity_name)]
    pub sandbox_id: Option<String>,
}

#[derive(Args, Debug)]
pub struct WorkspaceRemoveArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox_id: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace_id: String,
}

#[derive(Args, Debug)]
pub struct WorkspaceTargetArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
}

#[derive(Args, Debug)]
pub struct WorkspaceTargetOrLocalArgs {
    #[arg(value_parser = parse_entity_name)]
    pub target: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: Option<String>,
}

#[derive(Args, Debug)]
pub struct WorkspaceDestroyArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    /// Remove the registry record even when host resources could not be released
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct WorkspaceWipeArgs {
    /// Remove registry records even when host resources could not be released
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct WorkspaceExecArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox_id: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace_id: String,
    #[arg(long, default_value = "/home")]
    pub cwd: String,
    /// Allow a working directory outside the workspace /home view, rewriting it
    /// to /home as before. By default an unreachable directory fails the command.
    #[arg(long)]
    pub no_strict_cwd: bool,
    /// Print the output exactly as the command wrote it, without removing
    /// injected token values.
    ///
    /// For debugging only. The output may contain a credential, so using this is
    /// recorded in the daemon log.
    #[arg(long)]
    pub no_scrub: bool,
    /// Run the command as a tracked background job.
    #[arg(long)]
    pub background: bool,
    /// Keep the workspace alive while a background job runs.
    #[arg(long, requires = "background")]
    pub keep_running: bool,
    /// Stop a background job after this many seconds.
    #[arg(long, value_name = "SECONDS", requires = "background")]
    pub ttl_secs: Option<u64>,
    #[arg(required = true, trailing_var_arg = true, value_parser = parse_non_empty_arg)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct WorkspaceJobArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox_id: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace_id: String,
    #[arg(long)]
    pub job: Option<String>,
}

#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("policy")
        .args([
            "keep_running",
            "no_keep_running",
            "idle_stop_after_secs",
            "destroy_after_secs",
        ])
        .required(true)
        .multiple(true)
))]
pub struct WorkspaceKeepArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    /// Pin the workspace against idle stops and destroy-after retention deletion.
    #[arg(long, conflicts_with = "no_keep_running")]
    pub keep_running: bool,
    /// Remove the keep-running pin instead of setting it.
    #[arg(long, conflicts_with = "keep_running")]
    pub no_keep_running: bool,
    /// Idle-stop window in seconds. Zero disables idle stopping for this workspace.
    #[arg(long, value_name = "SECONDS")]
    pub idle_stop_after_secs: Option<u64>,
    /// Destroy-after window in seconds. Zero keeps the stopped workspace.
    #[arg(long, value_name = "SECONDS")]
    pub destroy_after_secs: Option<u64>,
}

/// Stop the command a workspace is currently running.
#[derive(Args, Debug)]
pub struct WorkspaceCancelArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox_id: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace_id: String,
}

#[derive(Args, Debug)]
pub struct WorkspacePortPublishArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(value_parser = parse_non_empty_arg)]
    pub spec: String,
}

#[derive(Args, Debug)]
pub struct WorkspacePortUnpublishArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(value_parser = parse_non_empty_arg)]
    pub binding: String,
}

#[derive(Args, Debug)]
pub struct WorkspaceEnterArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(long, default_value = "/home")]
    pub cwd: String,
    #[arg(long, value_parser = parse_shell_path)]
    pub shell: Option<String>,
}

#[derive(Args, Debug)]
pub struct WorkspaceLogsArgs {
    #[arg(value_parser = parse_entity_name)]
    pub target: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: Option<String>,
    #[arg(long)]
    pub tail: Option<usize>,
    #[arg(long)]
    pub follow: bool,
}

#[derive(Args, Debug)]
pub struct WorkspaceSnapshotArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long = "label", value_name = "KEY=VALUE")]
    pub labels: Vec<String>,
    #[arg(long, default_value_t = false)]
    pub keep: bool,
    #[arg(long, value_name = "SECONDS")]
    pub ttl: Option<u64>,
    /// Run the workspace's /home/.enclave/quiesce hook before snapshotting.
    #[arg(long)]
    pub quiesce: bool,
}

#[derive(Args, Debug)]
pub struct WorkspaceRestoreArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    pub snapshot: String,
    /// Seed from another workspace's snapshot instead of this workspace's.
    #[arg(long, value_name = "WORKSPACE")]
    pub source_workspace: Option<String>,
    /// Source workspace's sandbox; defaults to the target's sandbox.
    #[arg(long, value_name = "SANDBOX")]
    pub source_sandbox: Option<String>,
}

#[derive(Args, Debug)]
pub struct WorkspaceSnapshotExportArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(value_parser = parse_entity_name)]
    pub snapshot: String,
    #[arg(long, value_name = "PATH")]
    pub output: PathBuf,
}

#[derive(Args, Debug)]
pub struct WorkspaceSnapshotImportArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long, default_value_t = false)]
    pub replace: bool,
    #[arg(value_name = "ARCHIVE")]
    pub archive: PathBuf,
}

#[derive(Args, Debug)]
pub struct WorkspaceSnapshotDeleteArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(value_parser = parse_entity_name)]
    pub snapshot: String,
}

#[derive(Args, Debug)]
pub struct WorkspaceSnapshotGcArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(long, default_value_t = default_snapshot_keep())]
    pub keep: usize,
    #[arg(long, value_name = "SECONDS")]
    pub max_age: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct WorkspaceSnapshotVerifyArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(value_parser = parse_entity_name)]
    pub snapshot: String,
}

#[derive(clap::Args, Debug)]
pub struct WorkspaceSnapshotDiffArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    pub from: String,
    pub to: String,
}

#[derive(clap::Subcommand, Debug)]
pub enum WorkspaceNetworkCommands {
    Get(WorkspaceTargetArgs),
    Set(WorkspaceNetworkSetArgs),
    Summary(WorkspaceTargetArgs),
    Log(WorkspaceNetworkLogArgs),
}

#[derive(clap::Args, Debug)]
pub struct WorkspaceNetworkLogArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(long, value_parser = ["allow", "deny"])]
    pub verdict: Option<String>,
    #[arg(long)]
    pub limit: Option<usize>,
    #[arg(long)]
    pub follow: bool,
}

#[derive(clap::Args, Debug)]
#[command(group(
    clap::ArgGroup::new("source").args(["preset", "policy_file"]).required(true)
))]
pub struct WorkspaceNetworkSetArgs {
    #[arg(value_parser = parse_entity_name)]
    pub sandbox: String,
    #[arg(value_parser = parse_entity_name)]
    pub workspace: String,
    #[arg(long, value_parser = ["internet", "host-bridge", "none", "loopback-only", "internet-no-lan", "package-registries"])]
    pub preset: Option<String>,
    #[arg(long, value_name = "PATH")]
    pub policy_file: Option<std::path::PathBuf>,
}
