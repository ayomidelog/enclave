use super::*;

pub(super) fn run_feed_list(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.feeds.catalog", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    let feeds = response
        .get("feeds")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if feeds.is_empty() {
        println!("no feed-backed lists");
        return Ok(());
    }
    for feed in &feeds {
        println!(
            "{}: {} ({})",
            feed.get("list").and_then(|v| v.as_str()).unwrap_or("?"),
            feed.get("feed")
                .and_then(|v| v.get("url"))
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
            feed.get("feed")
                .and_then(|v| v.get("channel"))
                .and_then(|v| v.as_str())
                .unwrap_or("?"),
        );
    }
    Ok(())
}

pub(super) fn run_feed_add(socket: &Path, args: NetworkFeedAddArgs) -> Result<()> {
    let content = std::fs::read_to_string(&args.file)
        .with_context(|| format!("failed to read {}", args.file.display()))?;
    let feed: serde_json::Value = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse {} as JSON", args.file.display()))?;
    let response = send_managed(
        socket,
        "network.feeds.set",
        json!({ "list": args.list, "feed": feed }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!("feed attached to list {}", args.list);
    Ok(())
}
