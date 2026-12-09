use super::*;

pub(super) fn run_lists_diff(socket: &Path, args: NetworkListsDiffArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.lists.diff",
        json!({ "name": args.name, "from": args.from, "to": args.to }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    for entry in response
        .get("added")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!("+ {}", entry.as_str().unwrap_or("?"));
    }
    for entry in response
        .get("removed")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!("- {}", entry.as_str().unwrap_or("?"));
    }
    if response
        .get("added_truncated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || response
            .get("removed_truncated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        println!("(truncated at 1000 entries per side)");
    }
    Ok(())
}

pub(super) fn run_lists_rollback(socket: &Path, args: NetworkListsRollbackArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.lists.rollback",
        json!({ "name": args.name, "version": args.version, "channel": args.channel }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "rolled back list {} ({}) to version {}",
        args.name,
        response
            .get("channel")
            .and_then(|v| v.as_str())
            .unwrap_or("?"),
        args.version,
    );
    Ok(())
}

pub(super) fn run_lists_catalog(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.lists.catalog", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    let lists = response
        .get("lists")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if lists.is_empty() {
        println!("no lists");
        return Ok(());
    }
    for list in lists {
        let channels = list
            .get("channels")
            .and_then(|value| value.as_object())
            .map(|channels| {
                channels
                    .iter()
                    .map(|(channel, version)| format!("{channel}={version}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        println!(
            "{} ({} version{}, {} entries){}",
            list.get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            list.get("versions")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            if list
                .get("versions")
                .and_then(|value| value.as_u64())
                .unwrap_or(0)
                == 1
            {
                ""
            } else {
                "s"
            },
            list.get("entries")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            if list
                .get("builtin")
                .and_then(|value| value.as_bool())
                .unwrap_or(false)
            {
                " [built-in]"
            } else {
                ""
            },
        );
        if !channels.is_empty() {
            println!("  channels: {channels}");
        }
        if let Some(feed) = list.get("feed").and_then(|value| value.as_str()) {
            println!("  feed: {feed}");
        }
    }
    Ok(())
}

pub(super) fn run_lists_show(socket: &Path, args: NetworkListsShowArgs) -> Result<()> {
    let response = send_managed(socket, "network.lists.show", json!({ "name": args.name }))?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{} ({}):",
        args.name,
        response
            .get("format")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
    );
    for version in response
        .get("versions")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        println!(
            "  v{}: {} entries, digest {} ({})",
            version
                .get("version")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            version
                .get("entries")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            version
                .get("digest")
                .and_then(|value| value.as_str())
                .map(short_digest)
                .unwrap_or("?"),
            version
                .get("created_at")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
        );
    }
    if let Some(channels) = response.get("channels").and_then(|value| value.as_object()) {
        for (channel, version) in channels {
            println!("  channel {channel}: v{version}");
        }
    }
    if let Some(feed) = response.get("feed") {
        if !feed.is_null() {
            println!(
                "  feed: {}",
                feed.get("url")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?")
            );
        }
    }
    Ok(())
}

pub(super) fn lists_text(file: Option<std::path::PathBuf>, text: Option<String>) -> Result<String> {
    match (file, text) {
        (Some(path), None) => std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display())),
        (None, Some(text)) => Ok(text),
        _ => unreachable!("clap requires exactly one of --file and --text"),
    }
}

pub(super) fn report_list_version(name: &str, response: &serde_json::Value) -> Result<()> {
    if is_json() {
        return emit_json(response.clone());
    }
    println!(
        "{name}: version {} ({} entries, digest {})",
        response
            .get("version")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
        response
            .get("entries")
            .and_then(|value| value.as_u64())
            .unwrap_or(0),
        response
            .get("digest")
            .and_then(|value| value.as_str())
            .map(short_digest)
            .unwrap_or("?"),
    );
    Ok(())
}

pub(super) fn run_lists_create(socket: &Path, args: NetworkListsCreateArgs) -> Result<()> {
    let text = lists_text(args.file, args.text)?;
    let mut params = json!({
        "name": args.name,
        "format": args.format,
        "text": text,
        "strict": args.strict,
    });
    if let Some(url) = args.feed_url {
        if args.feed_key.is_none() && args.feed_digest.is_none() {
            return Err(policy_error(
                "--feed-url needs --feed-key or --feed-digest: feeds without trust are refused"
                    .to_string(),
            ));
        }
        params["feed"] = json!({
            "url": url,
            "format": args.feed_format,
            "channel": args.feed_channel,
            "refresh_secs": args.feed_refresh,
            "minisign_key": args.feed_key,
            "digest": args.feed_digest,
        });
    }
    let response = send_managed(socket, "network.lists.create", params)?;
    report_list_version(&args.name, &response)
}

pub(super) fn run_lists_update(socket: &Path, args: NetworkListsUpdateArgs) -> Result<()> {
    let text = lists_text(args.file, args.text)?;
    let response = send_managed(
        socket,
        "network.lists.version",
        json!({
            "name": args.name,
            "format": args.format,
            "text": text,
            "strict": args.strict,
        }),
    )?;
    report_list_version(&args.name, &response)
}

pub(super) fn run_lists_entries(socket: &Path, args: NetworkListsEntriesArgs) -> Result<()> {
    if args.add.is_empty() && args.remove.is_empty() {
        return Err(policy_error(
            "nothing to change: pass --add and/or --remove".to_string(),
        ));
    }
    let response = send_managed(
        socket,
        "network.lists.entries",
        json!({
            "name": args.name,
            "add": args.add,
            "remove": args.remove,
            "strict": args.strict,
        }),
    )?;
    report_list_version(&args.name, &response)
}

pub(super) fn run_lists_channel(socket: &Path, args: NetworkListsChannelArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.lists.channel",
        json!({
            "name": args.name,
            "channel": args.channel,
            "version": args.version,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}: channel {} now at v{} (consumers re-pushed)",
        args.name, args.channel, args.version,
    );
    Ok(())
}

pub(super) fn run_lists_refresh(socket: &Path, args: NetworkListsRefreshArgs) -> Result<()> {
    let mut params = json!({});
    if let Some(name) = &args.name {
        params["name"] = json!(name);
    }
    let response = send_managed(socket, "network.lists.refresh", params)?;
    if is_json() {
        return emit_json(response);
    }
    if args.name.is_some() {
        report_refresh_outcome(&response);
        return Ok(());
    }
    for outcome in response
        .get("refreshed")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        report_refresh_outcome(&outcome);
    }
    Ok(())
}

pub(super) fn report_refresh_outcome(outcome: &serde_json::Value) {
    let name = outcome
        .get("name")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    match outcome.get("version").and_then(|value| value.as_str()) {
        Some(version) => println!("{name}: refreshed to v{version}"),
        None if outcome
            .get("kept_last_good")
            .and_then(|value| value.as_bool())
            .unwrap_or(false) =>
        {
            println!(
                "{name}: kept last-good ({})",
                outcome
                    .get("error")
                    .and_then(|value| value.as_str())
                    .unwrap_or("no change")
            );
        }
        None => println!("{name}: no change"),
    }
}

pub(super) fn run_lists_delete(socket: &Path, args: NetworkListsDeleteArgs) -> Result<()> {
    if let Some(version) = args.version {
        let response = send_managed(
            socket,
            "network.lists.delete_version",
            json!({ "name": args.name, "version": version }),
        )?;
        if is_json() {
            return emit_json(response);
        }
        println!("{}: deleted version {version}", args.name);
        return Ok(());
    }
    let response = send_managed(socket, "network.lists.delete", json!({ "name": args.name }))?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}: deleted ({} versions)",
        args.name,
        response
            .get("deleted_versions")
            .and_then(|value| value.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}
