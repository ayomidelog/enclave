mod cp;
pub(crate) mod display;
mod enter;
mod exec;
mod lifecycle;
mod logs;
mod network;
mod ports;
mod snapshots;

// Shared prelude for the submodules below: they each start with `use super::*`,
// so the argument types, result types, and request helpers they need are
// declared once here instead of being repeated in every file.
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Result};
use serde_json::json;

use crate::cli::{
    SnapshotCommands, WorkspaceCommands, WorkspaceCreateArgs, WorkspaceDestroyArgs,
    WorkspaceExecArgs, WorkspaceJobArgs, WorkspaceKeepArgs, WorkspaceListArgs, WorkspaceLogsArgs,
    WorkspacePortCommands, WorkspacePortPublishArgs, WorkspacePortUnpublishArgs,
    WorkspaceRemoveArgs, WorkspaceResizeArgs, WorkspaceRestoreArgs, WorkspaceSnapshotArgs,
    WorkspaceSnapshotDeleteArgs, WorkspaceSnapshotExportArgs, WorkspaceSnapshotGcArgs,
    WorkspaceSnapshotImportArgs, WorkspaceTargetArgs, WorkspaceTargetOrLocalArgs,
    WorkspaceWipeArgs,
};
use crate::workspace::{
    PublishedPortStatus, WorkspaceListItem, WorkspaceLogsResult, WorkspaceMetadata,
    WorkspaceSnapshotArchiveInfo, WorkspaceSnapshotInfo,
};

use super::{
    confirm_destructive_action, daemon, emit_json, is_json, print_operation_id,
    print_state_transition, report_retained_resources, require_confirmation, send, send_managed,
};

use exec::{resolve_workspace_target_from_optional, run_workspace_cancel, run_workspace_exec};
use lifecycle::{
    run_workspace_clone, run_workspace_create, run_workspace_destroy, run_workspace_list,
    run_workspace_pause, run_workspace_remove, run_workspace_resize, run_workspace_resume,
    run_workspace_start, run_workspace_stats, run_workspace_status, run_workspace_stop,
    run_workspace_wipe,
};
use logs::run_workspace_logs;
use network::run_workspace_network_command;
use ports::run_workspace_port_command;
use snapshots::{
    run_snapshot_diff, run_snapshot_verify, run_workspace_restore, run_workspace_snapshot,
    run_workspace_snapshot_delete, run_workspace_snapshot_export, run_workspace_snapshot_gc,
    run_workspace_snapshot_import, run_workspace_snapshot_list,
};

struct WorkspaceCommandContext<'a> {
    socket: &'a Path,
}

const LOG_FOLLOW_POLL_INTERVAL: Duration = Duration::from_millis(500);
const LOG_FOLLOW_MAX_POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(crate) fn run_workspace_command(socket: &Path, command: WorkspaceCommands) -> Result<()> {
    let ctx = WorkspaceCommandContext { socket };
    match command {
        WorkspaceCommands::Create(args) => run_workspace_create(&ctx, args),
        WorkspaceCommands::Clone(args) => run_workspace_clone(&ctx, args),
        WorkspaceCommands::Resize(args) => run_workspace_resize(&ctx, args),
        WorkspaceCommands::Cp(args) => cp::run_workspace_cp(&ctx, args),
        WorkspaceCommands::List(args) => run_workspace_list(&ctx, args),
        WorkspaceCommands::Remove(args) => run_workspace_remove(&ctx, args),
        WorkspaceCommands::Wipe(args) => run_workspace_wipe(&ctx, args),
        WorkspaceCommands::Start(args) => run_workspace_start(&ctx, args),
        WorkspaceCommands::Stop(args) => run_workspace_stop(&ctx, args),
        WorkspaceCommands::Pause(args) => run_workspace_pause(&ctx, args),
        WorkspaceCommands::Resume(args) => run_workspace_resume(&ctx, args),
        WorkspaceCommands::Destroy(args) => run_workspace_destroy(&ctx, args),
        WorkspaceCommands::Status(args) => run_workspace_status(&ctx, args),
        WorkspaceCommands::Stats(args) => run_workspace_stats(&ctx, args),
        WorkspaceCommands::Enter(args) => enter::run_workspace_enter(&ctx, args),
        WorkspaceCommands::Logs(args) => run_workspace_logs(&ctx, args),
        WorkspaceCommands::Snapshot(args) => run_workspace_snapshot(&ctx, args),
        WorkspaceCommands::SnapshotList(args) => run_workspace_snapshot_list(&ctx, args),
        WorkspaceCommands::Restore(args) => run_workspace_restore(&ctx, args),
        WorkspaceCommands::SnapshotGc(args) => run_workspace_snapshot_gc(&ctx, args),
        WorkspaceCommands::Exec(args) => run_workspace_exec(&ctx, args),
        WorkspaceCommands::Run(args) => run_workspace_exec(&ctx, args),
        WorkspaceCommands::Cancel(args) => run_workspace_cancel(&ctx, args),
        WorkspaceCommands::Jobs(args) => run_workspace_jobs(&ctx, args),
        WorkspaceCommands::Keep(args) => run_workspace_keep(&ctx, args),
        WorkspaceCommands::Port { command } => run_workspace_port_command(&ctx, command),
        WorkspaceCommands::Network { command } => run_workspace_network_command(&ctx, command),
    }
}

fn run_workspace_jobs(ctx: &WorkspaceCommandContext<'_>, args: WorkspaceJobArgs) -> Result<()> {
    let response = send_managed(
        ctx.socket,
        "workspace.jobs.list",
        json!({
            "sandbox": args.sandbox_id,
            "workspace": args.workspace_id,
            "job": args.job,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

fn run_workspace_keep(ctx: &WorkspaceCommandContext<'_>, args: WorkspaceKeepArgs) -> Result<()> {
    // Every field in this request is optional. Sending `null` for an omitted
    // field would mean "clear the override", so only the flags the caller gave
    // are included. In particular, changing a window must not silently pin or
    // unpin the workspace, and setting the pin must not erase the windows.
    let mut request = json!({"sandbox": args.sandbox, "workspace": args.workspace});
    if args.keep_running {
        request["keep_running"] = json!(true);
    } else if args.no_keep_running {
        request["keep_running"] = json!(false);
    }
    if let Some(seconds) = args.idle_stop_after_secs {
        request["idle_stop_after_secs"] = json!(seconds);
    }
    if let Some(seconds) = args.destroy_after_secs {
        request["destroy_after_secs"] = json!(seconds);
    }
    let response = send_managed(ctx.socket, "workspace.update", request)?;
    if is_json() {
        return emit_json(response);
    }
    println!("updated workspace lifecycle policy");
    Ok(())
}

pub(crate) fn run_snapshot_command(socket: &Path, command: SnapshotCommands) -> Result<()> {
    let ctx = WorkspaceCommandContext { socket };
    match command {
        SnapshotCommands::Create(args) => run_workspace_snapshot(&ctx, args),
        SnapshotCommands::List(args) => run_workspace_snapshot_list(&ctx, args),
        SnapshotCommands::Restore(args) => run_workspace_restore(&ctx, args),
        SnapshotCommands::Export(args) => run_workspace_snapshot_export(&ctx, args),
        SnapshotCommands::Import(args) => run_workspace_snapshot_import(&ctx, args),
        SnapshotCommands::Verify(args) => run_snapshot_verify(&ctx, args),
        SnapshotCommands::Diff(args) => run_snapshot_diff(&ctx, args),
        SnapshotCommands::Delete(args) => run_workspace_snapshot_delete(&ctx, args),
    }
}
