use super::*;

pub(super) fn run_workspace_snapshot(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceSnapshotArgs,
) -> Result<()> {
    tracing::info!(
        "creating snapshot for workspace '{}' in sandbox '{}'...",
        args.workspace,
        args.sandbox
    );
    let mut labels = serde_json::Map::new();
    for label in &args.labels {
        let (key, value) = label.split_once('=').ok_or_else(|| {
            anyhow::anyhow!("snapshot labels must use KEY=VALUE, found '{label}'")
        })?;
        labels.insert(key.to_string(), json!(value));
    }
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "name": args.name,
            "labels": labels,
            "keep": args.keep,
            "ttl_secs": args.ttl,
            "quiesce": args.quiesce,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let snapshot: WorkspaceSnapshotInfo = serde_json::from_value(response)?;
    println!("snapshot created: {}", snapshot.name);
    println!("created_at: {}", snapshot.created_at);
    println!("path: {}", snapshot.path);
    Ok(())
}

pub(super) fn run_workspace_snapshot_list(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceTargetArgs,
) -> Result<()> {
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot.list",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let snapshots: Vec<WorkspaceSnapshotInfo> = serde_json::from_value(response)?;
    display::print_snapshot_list(snapshots)
}

pub(super) fn run_workspace_restore(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceRestoreArgs,
) -> Result<()> {
    tracing::info!(
        "restoring workspace '{}' in sandbox '{}' from snapshot '{}'...",
        args.workspace,
        args.sandbox,
        args.snapshot
    );
    let response = send_managed(
        ctx.socket,
        "workspace.restore",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "snapshot": args.snapshot,
            "source_workspace": args.source_workspace,
            "source_sandbox": args.source_sandbox,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("workspace restored");
    Ok(())
}

pub(super) fn run_workspace_snapshot_delete(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceSnapshotDeleteArgs,
) -> Result<()> {
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot.delete",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "snapshot": args.snapshot,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("snapshot deleted: {}", args.snapshot);
    Ok(())
}

pub(super) fn run_workspace_snapshot_gc(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceSnapshotGcArgs,
) -> Result<()> {
    tracing::info!(
        "garbage collecting snapshots for workspace '{}' in sandbox '{}' (keeping {})...",
        args.workspace,
        args.sandbox,
        args.keep
    );
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot.gc",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "keep": args.keep,
            "max_age_secs": args.max_age,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let removed: Vec<WorkspaceSnapshotInfo> = serde_json::from_value(response)?;
    if removed.is_empty() {
        println!("no snapshots to remove");
    } else {
        println!("removed {} snapshot(s):", removed.len());
        for snapshot in &removed {
            println!("  {} ({})", snapshot.name, snapshot.created_at);
        }
    }
    Ok(())
}

pub(super) fn run_workspace_snapshot_export(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceSnapshotExportArgs,
) -> Result<()> {
    tracing::info!(
        "exporting snapshot '{}' for workspace '{}' in sandbox '{}'...",
        args.snapshot,
        args.workspace,
        args.sandbox
    );
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot.export",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "snapshot": args.snapshot,
            "output": args.output,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let archive: WorkspaceSnapshotArchiveInfo = serde_json::from_value(response)?;
    println!("snapshot exported: {}", archive.name);
    println!("archive: {}", archive.archive_path);
    Ok(())
}

pub(super) fn run_workspace_snapshot_import(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceSnapshotImportArgs,
) -> Result<()> {
    tracing::info!(
        "importing snapshot archive '{}' for workspace '{}' in sandbox '{}'...",
        args.archive.display(),
        args.workspace,
        args.sandbox
    );
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot.import",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "name": args.name,
            "replace": args.replace,
            "archive": args.archive,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let snapshot: WorkspaceSnapshotInfo = serde_json::from_value(response)?;
    println!("snapshot imported: {}", snapshot.name);
    println!("created_at: {}", snapshot.created_at);
    println!("path: {}", snapshot.path);
    Ok(())
}

pub(super) fn run_snapshot_verify(
    ctx: &WorkspaceCommandContext<'_>,
    args: crate::cli::WorkspaceSnapshotVerifyArgs,
) -> Result<()> {
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot.verify",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "snapshot": args.snapshot,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let report: crate::workspace::SnapshotVerification = serde_json::from_value(response)?;
    if report.ok {
        println!("snapshot {} verified ({})", report.name, report.actual);
        Ok(())
    } else {
        anyhow::bail!(
            "snapshot {} does not match its recorded digest (expected {:?}, got {})",
            report.name,
            report.expected,
            report.actual
        )
    }
}

pub(super) fn run_snapshot_diff(
    ctx: &WorkspaceCommandContext<'_>,
    args: crate::cli::WorkspaceSnapshotDiffArgs,
) -> Result<()> {
    let response = send_managed(
        ctx.socket,
        "workspace.snapshot.diff",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "from": args.from,
            "to": args.to,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let changes: Vec<crate::workspace::SnapshotDiffEntry> = serde_json::from_value(response)?;
    if changes.is_empty() {
        println!("snapshots are identical");
    }
    for change in changes {
        println!("{:<8} {}", change.change, change.path);
    }
    Ok(())
}
