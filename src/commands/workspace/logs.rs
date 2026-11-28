use super::*;

pub(super) fn run_workspace_logs(
    ctx: &WorkspaceCommandContext<'_>,
    args: WorkspaceLogsArgs,
) -> Result<()> {
    let (sandbox, workspace) =
        resolve_workspace_target_from_optional(ctx, &args.target, args.workspace.as_deref())?;
    let mut logs = fetch_workspace_logs(ctx, &sandbox, &workspace, args.tail)?;
    if is_json() {
        if !args.follow {
            return emit_json(serde_json::to_value(&logs)?);
        }
        print_json_chunk(&logs)?;
    } else if logs.content.is_empty() {
        println!("no logs");
    } else {
        print!("{}", logs.content);
        std::io::stdout().flush()?;
    }
    if !args.follow {
        return Ok(());
    }

    let mut offset = logs.next_offset;
    let mut stream_id = logs.stream_id;
    let mut poll_interval = LOG_FOLLOW_POLL_INTERVAL;
    loop {
        // When the daemon still has buffered content, come straight back for it
        // instead of sleeping: a follower catching up on a large log should not
        // pay the idle poll interval for every chunk.
        if !logs.has_more {
            thread::sleep(poll_interval);
        }
        logs = fetch_workspace_logs_at_offset(
            ctx,
            &sandbox,
            &workspace,
            offset,
            stream_id.as_deref(),
        )?;
        if logs.content.is_empty() && !logs.reset {
            poll_interval = std::cmp::min(
                poll_interval.saturating_mul(2),
                LOG_FOLLOW_MAX_POLL_INTERVAL,
            );
            continue;
        }
        poll_interval = LOG_FOLLOW_POLL_INTERVAL;
        if is_json() {
            print_json_chunk(&logs)?;
        } else {
            if logs.reset {
                print!("\n[enclave] log stream reset; showing current log content\n");
            }
            print!("{}", logs.content);
            std::io::stdout().flush()?;
        }
        offset = logs.next_offset;
        stream_id = logs.stream_id;
    }
}

fn print_json_chunk(logs: &WorkspaceLogsResult) -> Result<()> {
    let operation_id =
        crate::client::last_operation_id().unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let envelope = enclave_protocol::Envelope::success(operation_id, serde_json::to_value(logs)?);
    println!("{}", serde_json::to_string(&envelope)?);
    Ok(())
}

fn fetch_workspace_logs(
    ctx: &WorkspaceCommandContext<'_>,
    sandbox: &str,
    workspace: &str,
    tail: Option<usize>,
) -> Result<WorkspaceLogsResult> {
    let response = send_managed(
        ctx.socket,
        "workspace.logs",
        json!({
            "sandbox": sandbox,
            "workspace": workspace,
            "tail": tail,
        }),
    )?;
    serde_json::from_value(response).map_err(Into::into)
}

fn fetch_workspace_logs_at_offset(
    ctx: &WorkspaceCommandContext<'_>,
    sandbox: &str,
    workspace: &str,
    offset: u64,
    stream_id: Option<&str>,
) -> Result<WorkspaceLogsResult> {
    let response = send_managed(
        ctx.socket,
        "workspace.logs",
        json!({
            "sandbox": sandbox,
            "workspace": workspace,
            "offset": offset,
            "stream_id": stream_id,
        }),
    )?;
    serde_json::from_value(response).map_err(Into::into)
}
