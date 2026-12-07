use super::*;

pub(super) fn run_monitor(socket: &Path, args: NetworkMonitorArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.monitor",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "on": args.state == "on",
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let on = response
        .get("monitor")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(args.state == "on");
    let resolver = response
        .get("resolver")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("?");
    if on {
        println!(
            "monitor DNS enabled for {}/{} (resolver {resolver})",
            args.sandbox, args.workspace
        );
    } else {
        println!(
            "monitor DNS disabled for {}/{}",
            args.sandbox, args.workspace
        );
    }
    Ok(())
}

pub(super) fn run_log(socket: &Path, args: NetworkLogArgs) -> Result<()> {
    let mut since_seq = args.since_seq;
    loop {
        let response = send_managed(
            socket,
            "network.log",
            json!({
                "sandbox": args.sandbox,
                "workspace": args.workspace,
                "verdict": args.verdict,
                "name": args.name,
                "since": args.since,
                "since_seq": since_seq,
                "limit": args.limit,
            }),
        )?;
        if is_json() && !args.follow {
            return emit_json(response);
        }
        let mut entries = response
            .get("entries")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        entries.sort_by_key(|entry| entry.get("seq").and_then(serde_json::Value::as_u64));
        if is_json() {
            for entry in &entries {
                println!("{}", serde_json::to_string(entry)?);
            }
        } else if entries.is_empty() && since_seq.is_none() && args.since.is_none() {
            println!("no decision log entries");
        } else {
            for entry in &entries {
                println!("{}", render_log_entry(entry));
            }
        }
        if !args.follow {
            return Ok(());
        }
        since_seq = entries
            .iter()
            .filter_map(|entry| entry.get("seq").and_then(serde_json::Value::as_u64))
            .max()
            .or(since_seq);
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

pub(super) fn render_log_entry(entry: &serde_json::Value) -> String {
    let get = |key: &str| entry.get(key).and_then(serde_json::Value::as_str);
    format!(
        "{} {} {} {} {}",
        get("ts").unwrap_or("?"),
        get("tier").unwrap_or("?"),
        get("verdict").unwrap_or("?"),
        get("name").unwrap_or("?"),
        get("workspace").unwrap_or("-"),
    )
}

pub(super) fn run_stats(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "network.stats", json!({}))?;
    if is_json() {
        return emit_json(response);
    }
    if !response
        .get("running")
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
    {
        println!("netd is not running");
        return Ok(());
    }
    let stats = response.get("stats").cloned().unwrap_or(Value::Null);
    let get = |key: &str| {
        stats
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    println!(
        "dns: {} queries ({} forwarded, {} cache hits, {} policy denies)",
        get("queries"),
        get("forwarded"),
        get("cache_hits"),
        get("denied_policy"),
    );
    println!(
        "proxy: {} spliced, {} denied, {} http requests ({} denied)",
        get("proxied"),
        get("proxy_denied"),
        get("http_requests"),
        get("http_denied"),
    );
    println!(
        "drops: {} malformed, {} rebinding, {} refused inserts, {} upstream errors",
        get("dropped_malformed"),
        get("denied_rebinding"),
        get("insert_refused"),
        get("upstream_errors"),
    );
    Ok(())
}

pub(super) fn run_summary(socket: &Path, args: NetworkSummaryArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.summary",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "top": args.top,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let get = |key: &str| response.get(key).and_then(serde_json::Value::as_u64);
    println!(
        "{} decisions ({} allowed, {} denied, {} would-deny)",
        get("total").unwrap_or(0),
        get("allowed").unwrap_or(0),
        get("denied").unwrap_or(0),
        get("would_deny").unwrap_or(0),
    );
    if let Some(names) = response
        .get("top_names")
        .and_then(serde_json::Value::as_array)
    {
        for name in names {
            println!(
                "  {} x{} ({} denied)",
                name.get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?"),
                name.get("count")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
                name.get("denied")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            );
        }
    }
    if let Some(rules) = response.get("rules").and_then(serde_json::Value::as_array) {
        if !rules.is_empty() {
            println!("rules:");
            for rule in rules {
                println!(
                    "  {} x{}",
                    rule.get("rule_id").and_then(|v| v.as_str()).unwrap_or("?"),
                    rule.get("hits")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                );
            }
        }
    }
    if let Some(unused) = response
        .get("unused_rules")
        .and_then(serde_json::Value::as_array)
    {
        if !unused.is_empty() {
            println!("unused rules (zero hits; candidates for removal):");
            for rule in unused {
                println!(
                    "  {} [{}]",
                    rule.get("rule_id").and_then(|v| v.as_str()).unwrap_or("?"),
                    rule.get("layer").and_then(|v| v.as_str()).unwrap_or("?"),
                );
            }
        }
    }
    if let Some(lists) = response
        .get("never_hit_lists")
        .and_then(serde_json::Value::as_array)
    {
        if !lists.is_empty() {
            println!("never-hit allow lists:");
            for list in lists {
                println!("  {}", list.as_str().unwrap_or("?"));
            }
        }
    }
    Ok(())
}
