mod admin;
mod audit;
mod auth;
mod common;
mod config;
mod daemon;
mod dev;
mod lease;
mod migrate;
mod network;
mod observability;
mod operation;
mod plugin;
mod project;
mod runtime;
mod sandbox_template;
mod service;
mod session;
mod template;
mod workspace;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::paths;

use common::parse_entity_name;

pub use admin::{
    PolicyClearArgs, PolicyDefaultArgs, PolicyRuleArgs, RegistryRepairArgs, RootfsExportArgs,
    RootfsFetchArgs, RootfsImportArgs,
};
pub use audit::{AuditCommands, AuditExportArgs, AuditListArgs};
pub use auth::{
    AuthListArgs, AuthStateArgs, AuthStoreArgs, AuthTokenArgs, AuthTokenCommands,
    RemoteTokenCreateArgs, RemoteTokenListArgs, RemoteTokenRevokeArgs, RewrapArgs,
};
pub use common::{
    CreateArgs, DestroyArgs, DoctorArgs, PsArgs, RestartArgs, SandboxResizeArgs, TlsServerArgs,
    UpArgs, ValidateArgs, WipeArgs,
};
pub use config::{ConfigCommands, ConfigShowArgs};
pub use daemon::{DaemonLaunchArgs, DrainArgs, RunArgs, StartArgs, StopArgs};
pub use dev::DevArgs;
pub use lease::{LeaseCommands, LeaseIdArgs};
pub use migrate::{MigrateCheckArgs, MigrateCommands};
pub use network::{
    NetworkAllowArgs, NetworkBlockArgs, NetworkCaAttachArgs, NetworkCaCommand, NetworkCaInitArgs,
    NetworkCaShowArgs, NetworkCeilingCommand, NetworkCeilingSetArgs, NetworkCeilingShowArgs,
    NetworkCommands, NetworkDenyArgs, NetworkDriftArgs, NetworkExplainArgs, NetworkFeedAddArgs,
    NetworkFeedCommand, NetworkLayersCommand, NetworkLearnCommand, NetworkLearnGenerateArgs,
    NetworkLearnShowArgs, NetworkListsChannelArgs, NetworkListsCommand, NetworkListsCreateArgs,
    NetworkListsDeleteArgs, NetworkListsDiffArgs, NetworkListsEntriesArgs, NetworkListsRefreshArgs,
    NetworkListsRollbackArgs, NetworkListsShowArgs, NetworkListsUpdateArgs, NetworkLogArgs,
    NetworkMeshAddArgs, NetworkMeshCommand, NetworkMeshListArgs, NetworkMeshRemoveArgs,
    NetworkModeArgs, NetworkMonitorArgs, NetworkPresetCommand, NetworkPresetShowArgs,
    NetworkProfileCommand, NetworkProfileSaveArgs, NetworkProfileUseArgs, NetworkProfilesCommand,
    NetworkProfilesDeleteArgs, NetworkProfilesSetArgs, NetworkProfilesShowArgs,
    NetworkProjectLayerCommand, NetworkProjectLayerSetArgs, NetworkProjectLayerShowArgs,
    NetworkReportArgs, NetworkRuleCommand, NetworkRuleRemoveArgs, NetworkSetArgs, NetworkShowArgs,
    NetworkSummaryArgs, NetworkSystemLayerClearArgs, NetworkSystemLayerCommand,
    NetworkSystemLayerSetArgs, NetworkValidateArgs,
};
pub use observability::{
    BugReportArgs, CompletionsArgs, InspectArgs, LogsArgs, ObservabilityCommands, TraceArgs,
};
pub use operation::{OperationCommands, OperationIdArgs, OperationListArgs, OperationWaitArgs};
pub use plugin::{PluginCommands, PluginKeyCommands, PluginKeyNameArgs, PluginValidateArgs};
pub use project::{
    ProjectCommands, ProjectNameArgs, SharedProjectCeilingArgs, SharedProjectCommands,
    SharedProjectCreateArgs, SharedProjectMemberArgs, SharedProjectRoleArgs,
    SharedProjectUsageArgs,
};
pub use runtime::{
    RuntimeCommands, RuntimeInstallArgs, RuntimeListArgs, RuntimePathArgs, RuntimeRemoveArgs,
    RuntimeUpgradeArgs, RuntimeUseArgs, RuntimeVerifyArgs,
};
pub use sandbox_template::{
    SandboxTemplateBuildArgs, SandboxTemplateCommands, SandboxTemplateRemoveArgs,
};
pub use service::{
    ServiceAccessArgs, ServiceCommands, ServiceInstallArgs, ServiceLogsArgs, ServicePrintUnitArgs,
};
pub use session::{
    WorkspaceCommandInternalArgs, WorkspaceFileReceiveArgs, WorkspaceSessionBootstrapArgs,
    WorkspaceSessionInitArgs, WorkspaceSessionLaunchArgs, WorkspaceSessionLoopArgs,
    WorkspaceSessionPersistentHelperArgs,
};
pub use template::{
    TemplateBuildArgs, TemplateCommands, TemplateExportArgs, TemplateFetchArgs, TemplateImportArgs,
    TemplateInstantiateArgs, TemplateListArgs, TemplateRemoveArgs, TemplateShowArgs,
};
pub use workspace::{
    WorkspaceCancelArgs, WorkspaceCloneArgs, WorkspaceCpArgs, WorkspaceCreateArgs,
    WorkspaceDestroyArgs, WorkspaceEnterArgs, WorkspaceExecArgs, WorkspaceJobArgs,
    WorkspaceKeepArgs, WorkspaceListArgs, WorkspaceLogsArgs, WorkspaceNetworkCommands,
    WorkspaceNetworkLogArgs, WorkspaceNetworkSetArgs, WorkspacePortPublishArgs,
    WorkspacePortUnpublishArgs, WorkspaceRemoveArgs, WorkspaceResizeArgs, WorkspaceRestoreArgs,
    WorkspaceSnapshotArgs, WorkspaceSnapshotDeleteArgs, WorkspaceSnapshotDiffArgs,
    WorkspaceSnapshotExportArgs, WorkspaceSnapshotGcArgs, WorkspaceSnapshotImportArgs,
    WorkspaceSnapshotVerifyArgs, WorkspaceTargetArgs, WorkspaceTargetOrLocalArgs,
    WorkspaceWipeArgs,
};

#[derive(Parser, Debug)]
#[command(
    name = "enclave",
    version,
    about = "Enclave Linux workspace isolation platform"
)]
pub struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[arg(long, global = true, value_name = "PATH", default_value_os_t = default_socket_arg())]
    pub socket: PathBuf,
    #[arg(long, global = true)]
    pub start_daemon: bool,
    #[arg(long, global = true, help = "emit phase timing diagnostics to stderr")]
    pub verbose: bool,
    #[arg(
        long,
        global = true,
        value_name = "FORMAT",
        value_parser = ["auto", "text", "json"],
        help = "log format: auto, text, or json"
    )]
    pub log_format: Option<String>,
    #[arg(
        long,
        global = true,
        value_name = "NAME",
        help = "project namespace: a dedicated project daemon when one exists, otherwise a shared-daemon project"
    )]
    pub project: Option<String>,
    /// Connect to a mutually authenticated TLS control listener.
    #[arg(long, global = true, value_name = "HOST:PORT")]
    pub tls_address: Option<String>,
    #[arg(long = "tls-ca", global = true, value_name = "PATH")]
    pub tls_remote_ca: Option<PathBuf>,
    #[arg(long = "tls-client-cert", global = true, value_name = "PATH")]
    pub tls_remote_cert: Option<PathBuf>,
    #[arg(long = "tls-client-key", global = true, value_name = "PATH")]
    pub tls_remote_key: Option<PathBuf>,
    /// Authenticate with a bearer token from this file instead of a client
    /// certificate. The value is never an argument, so it stays out of the
    /// shell history and the process list.
    #[arg(long = "tls-token-file", global = true, value_name = "PATH")]
    pub tls_token_file: Option<PathBuf>,
    #[arg(long, global = true, value_name = "NAME")]
    pub tls_server_name: Option<String>,
    /// Connect through an SSH tunnel that forwards the remote daemon
    /// socket. The destination passes to `ssh` as is (`user@host`, with
    /// an optional `:port`); authentication comes from the SSH setup.
    #[arg(long, global = true, value_name = "DESTINATION")]
    pub ssh: Option<String>,
    /// The daemon socket path on the SSH host. Defaults to the standard
    /// daemon socket path.
    #[arg(long, global = true, value_name = "PATH")]
    pub ssh_socket: Option<PathBuf>,
    /// An SSH identity file for the tunnel. Without it the SSH
    /// configuration and agent decide.
    #[arg(long, global = true, value_name = "PATH")]
    pub ssh_identity: Option<PathBuf>,
    /// An extra `ssh -o` option as KEY=VALUE, for host-key policy,
    /// timeouts, and anything else the SSH setup does not cover. Repeat
    /// for more; flags win over `enclave.toml` by coming first.
    #[arg(long, global = true, value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
    pub ssh_opt: Vec<String>,
    #[arg(
        long,
        global = true,
        alias = "porcelain",
        help = "emit one typed JSON envelope on stdout"
    )]
    pub json: bool,
    #[arg(
        long,
        global = true,
        help = "never prompt; destructive commands fail unless --yes is given"
    )]
    pub non_interactive: bool,
    #[arg(
        long,
        short = 'y',
        global = true,
        help = "answer yes to confirmation prompts"
    )]
    pub yes: bool,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(hide = true)]
    Internal {
        #[command(subcommand)]
        command: Box<InternalCommands>,
    },
    Daemon {
        #[command(subcommand)]
        command: Box<DaemonCommands>,
    },
    Ping,
    Health,
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    Doctor(DoctorArgs),
    Init,
    Up(UpArgs),
    Dev(DevArgs),
    Down,
    Validate(ValidateArgs),
    Restart(RestartArgs),
    Create(CreateArgs),
    Start {
        #[arg(value_parser = parse_entity_name)]
        sandbox: String,
    },
    Stop {
        #[arg(value_parser = parse_entity_name)]
        sandbox: String,
    },
    Pause {
        #[arg(value_parser = parse_entity_name)]
        sandbox: String,
    },
    Resume {
        #[arg(value_parser = parse_entity_name)]
        sandbox: String,
    },
    Resize(SandboxResizeArgs),
    Destroy(DestroyArgs),
    List,
    Stats,
    Ps(PsArgs),
    Status {
        #[arg(value_parser = parse_entity_name)]
        sandbox: String,
    },
    /// List a sandbox's workspaces as discoverable services.
    Services {
        #[arg(value_parser = parse_entity_name)]
        sandbox: String,
    },
    Remove {
        #[arg(value_parser = parse_entity_name)]
        sandbox_id: String,
    },
    Wipe(WipeArgs),
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommands,
    },
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommands,
    },
    Registry {
        #[command(subcommand)]
        command: RegistryCommands,
    },
    Rootfs {
        #[command(subcommand)]
        command: RootfsCommands,
    },
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommands,
    },
    Service {
        #[command(subcommand)]
        command: ServiceCommands,
    },
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },
    Logs(LogsArgs),
    Lease {
        #[command(subcommand)]
        command: LeaseCommands,
    },
    Migrate {
        #[command(subcommand)]
        command: MigrateCommands,
    },
    Network {
        #[command(subcommand)]
        command: NetworkCommands,
    },
    Inspect(InspectArgs),
    Trace(TraceArgs),
    BugReport(BugReportArgs),
    Completions(CompletionsArgs),
    Template {
        #[command(subcommand)]
        command: TemplateCommands,
    },
    SandboxTemplate {
        #[command(subcommand)]
        command: SandboxTemplateCommands,
    },
    /// Inspect or cancel lifecycle operations.
    #[command(visible_alias = "operations")]
    Operation {
        #[command(subcommand)]
        command: OperationCommands,
    },
    Plugin {
        #[command(subcommand)]
        command: PluginCommands,
    },
    Project {
        #[command(subcommand)]
        command: ProjectCommands,
    },
    /// A command contributed by an enabled plugin. See `enclave plugin commands`.
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Subcommand, Debug)]
pub enum DaemonCommands {
    Run(RunArgs),
    Start(StartArgs),
    Stop(StopArgs),
    Status,
    Drain(DrainArgs),
}

#[derive(Subcommand, Debug)]
pub enum InternalCommands {
    WorkspaceSessionLaunch(Box<WorkspaceSessionLaunchArgs>),
    WorkspaceSessionInit(Box<WorkspaceSessionInitArgs>),
    WorkspaceSessionBootstrap(WorkspaceSessionBootstrapArgs),
    WorkspaceSessionLoop(WorkspaceSessionLoopArgs),
    WorkspaceSessionPersistentHelper(WorkspaceSessionPersistentHelperArgs),
    WorkspaceCommand(WorkspaceCommandInternalArgs),
    WorkspaceFileReceive(WorkspaceFileReceiveArgs),
}

#[derive(Subcommand, Debug)]
pub enum WorkspaceCommands {
    Create(WorkspaceCreateArgs),
    Clone(WorkspaceCloneArgs),
    Resize(WorkspaceResizeArgs),
    Cp(WorkspaceCpArgs),
    List(WorkspaceListArgs),
    Remove(WorkspaceRemoveArgs),
    Wipe(WorkspaceWipeArgs),
    Start(WorkspaceTargetArgs),
    Stop(WorkspaceTargetArgs),
    Pause(WorkspaceTargetArgs),
    Resume(WorkspaceTargetArgs),
    Destroy(WorkspaceDestroyArgs),
    Status(WorkspaceTargetArgs),
    Stats(WorkspaceTargetOrLocalArgs),
    Enter(WorkspaceEnterArgs),
    Logs(WorkspaceLogsArgs),
    Snapshot(WorkspaceSnapshotArgs),
    SnapshotList(WorkspaceTargetArgs),
    Restore(WorkspaceRestoreArgs),
    SnapshotGc(WorkspaceSnapshotGcArgs),
    Exec(WorkspaceExecArgs),
    Run(WorkspaceExecArgs),
    /// Stop the command this workspace is running right now.
    Cancel(WorkspaceCancelArgs),
    /// List tracked foreground and background jobs.
    Jobs(WorkspaceJobArgs),
    /// Change a workspace's keep-running pin or idle/retention windows.
    Keep(WorkspaceKeepArgs),
    Port {
        #[command(subcommand)]
        command: WorkspacePortCommands,
    },
    Network {
        #[command(subcommand)]
        command: crate::cli::workspace::WorkspaceNetworkCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum WorkspacePortCommands {
    Publish(WorkspacePortPublishArgs),
    Unpublish(WorkspacePortUnpublishArgs),
    List(WorkspaceTargetArgs),
}

#[derive(Subcommand, Debug)]
pub enum SnapshotCommands {
    Create(WorkspaceSnapshotArgs),
    List(WorkspaceTargetArgs),
    Restore(WorkspaceRestoreArgs),
    Export(WorkspaceSnapshotExportArgs),
    Import(WorkspaceSnapshotImportArgs),
    Verify(WorkspaceSnapshotVerifyArgs),
    Diff(WorkspaceSnapshotDiffArgs),
    Delete(WorkspaceSnapshotDeleteArgs),
}

#[derive(Subcommand, Debug)]
pub enum RegistryCommands {
    Repair(RegistryRepairArgs),
}

#[derive(Subcommand, Debug)]
pub enum RootfsCommands {
    Export(RootfsExportArgs),
    Import(RootfsImportArgs),
    Fetch(RootfsFetchArgs),
}

#[derive(Subcommand, Debug)]
pub enum PolicyCommands {
    Show,
    Default(PolicyDefaultArgs),
    Allow(PolicyRuleArgs),
    Deny(PolicyRuleArgs),
    Clear(PolicyClearArgs),
}

#[derive(Subcommand, Debug)]
pub enum AuthCommands {
    /// Re-seal every stored token under the current auth key version.
    Rewrap(RewrapArgs),
    Login(AuthTokenArgs),
    Store(AuthStoreArgs),
    List(AuthListArgs),
    Logout(AuthTokenArgs),
    Token {
        #[command(subcommand)]
        command: AuthTokenCommands,
    },
}

pub(super) fn default_socket_arg() -> PathBuf {
    paths::default_socket_path()
}

pub(super) fn default_state_dir_arg() -> PathBuf {
    paths::default_state_dir()
}

pub(super) fn default_pid_file_arg() -> PathBuf {
    paths::default_pid_file()
}

pub(super) fn default_snapshot_keep() -> usize {
    crate::workspace::DEFAULT_SNAPSHOT_KEEP
}
