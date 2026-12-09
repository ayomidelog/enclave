use super::*;

pub(super) fn run_workspace_network_command(
    ctx: &WorkspaceCommandContext<'_>,
    command: crate::cli::WorkspaceNetworkCommands,
) -> Result<()> {
    match command {
        crate::cli::WorkspaceNetworkCommands::Get(args) => {
            let response = send_managed(
                ctx.socket,
                "workspace.network.get",
                json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!("{}", serde_json::to_string_pretty(&response)?);
            Ok(())
        }
        crate::cli::WorkspaceNetworkCommands::Set(args) => {
            let mut request = json!({
                "sandbox": args.sandbox,
                "workspace": args.workspace,
            });
            if let Some(preset) = args.preset {
                request["network_preset"] = json!(preset);
            }
            if let Some(path) = args.policy_file {
                let policy: serde_json::Value = serde_json::from_slice(&std::fs::read(&path)?)?;
                request["network"] = policy;
            }
            let response = send_managed(ctx.socket, "workspace.network.set", request)?;
            if is_json() {
                return emit_json(response);
            }
            println!("updated workspace network policy");
            Ok(())
        }
        crate::cli::WorkspaceNetworkCommands::Summary(args) => {
            let response = send_managed(
                ctx.socket,
                "workspace.network.summary",
                json!({ "sandbox": args.sandbox, "workspace": args.workspace }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!("{}", serde_json::to_string_pretty(&response)?);
            Ok(())
        }
        crate::cli::WorkspaceNetworkCommands::Log(args) => run_network_log(ctx, args),
    }
}

fn run_network_log(
    ctx: &WorkspaceCommandContext<'_>,
    args: crate::cli::WorkspaceNetworkLogArgs,
) -> Result<()> {
    let mut since_seq = 0u64;
    let entries = fetch_network_log(ctx, &args, since_seq)?;
    print_network_log(&entries)?;
    since_seq = entries
        .iter()
        .filter_map(|entry| entry.get("seq").and_then(serde_json::Value::as_u64))
        .max()
        .unwrap_or(0);
    if !args.follow {
        return Ok(());
    }
    let mut poll_interval = LOG_FOLLOW_POLL_INTERVAL;
    loop {
        std::thread::sleep(poll_interval);
        let entries = fetch_network_log(ctx, &args, since_seq)?;
        if entries.is_empty() {
            poll_interval = std::cmp::min(
                poll_interval.saturating_mul(2),
                LOG_FOLLOW_MAX_POLL_INTERVAL,
            );
            continue;
        }
        poll_interval = LOG_FOLLOW_POLL_INTERVAL;
        print_network_log(&entries)?;
        since_seq = entries
            .iter()
            .filter_map(|entry| entry.get("seq").and_then(serde_json::Value::as_u64))
            .max()
            .unwrap_or(since_seq);
    }
}

fn fetch_network_log(
    ctx: &WorkspaceCommandContext<'_>,
    args: &crate::cli::WorkspaceNetworkLogArgs,
    since_seq: u64,
) -> Result<Vec<serde_json::Value>> {
    let response = send_managed(
        ctx.socket,
        "workspace.network.log",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "verdict": args.verdict,
            "since_seq": since_seq,
            "limit": args.limit.unwrap_or(100),
        }),
    )?;
    Ok(response.as_array().cloned().unwrap_or_default())
}

fn print_network_log(entries: &[serde_json::Value]) -> Result<()> {
    if is_json() {
        for entry in entries {
            println!("{}", serde_json::to_string(entry)?);
        }
        return Ok(());
    }
    if entries.is_empty() {
        println!("no network log entries");
        return Ok(());
    }
    let mut ordered = entries.to_vec();
    ordered.sort_by_key(|entry| entry.get("seq").and_then(serde_json::Value::as_u64));
    for entry in &ordered {
        let verdict = entry
            .get("verdict")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        let name = entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        let at = entry
            .get("at")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        println!("{at} {verdict} {name}");
    }
    Ok(())
}
