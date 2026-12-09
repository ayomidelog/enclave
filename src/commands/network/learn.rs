use super::*;

pub(super) fn run_learn_show(socket: &Path, args: NetworkLearnShowArgs) -> Result<()> {
    let mut params = json!({
        "sandbox": args.sandbox,
        "workspace": args.workspace,
    });
    if let Some(top) = args.top {
        params["top"] = json!(top);
    }
    if let Some(limit) = args.limit {
        params["limit"] = json!(limit);
    }
    let response = send_managed(socket, "network.learn.show", params)?;
    if is_json() {
        return emit_json(response);
    }
    let names = response
        .get("names")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if names.is_empty() {
        println!("{}/{}: no observations", args.sandbox, args.workspace);
        return Ok(());
    }
    for name in names {
        let ports = name
            .get("ports")
            .and_then(|value| value.as_array())
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(|port| port.as_u64().map(|port| port.to_string()))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        println!(
            "{}: {} hits ({} allow, {} deny, {} would-deny){}",
            name.get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            name.get("hits")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            name.get("allowed")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            name.get("denied")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            name.get("would_deny")
                .and_then(|value| value.as_u64())
                .unwrap_or(0),
            if ports.is_empty() {
                String::new()
            } else {
                format!(" ports {ports}")
            },
        );
    }
    Ok(())
}

pub(super) fn run_learn_generate(socket: &Path, args: NetworkLearnGenerateArgs) -> Result<()> {
    let mut params = json!({
        "sandbox": args.sandbox,
        "workspace": args.workspace,
    });
    if let Some(verdict) = &args.verdict {
        params["verdict"] = json!(verdict);
    }
    if let Some(min_hits) = args.min_hits {
        params["min_hits"] = json!(min_hits);
    }
    if let Some(top) = args.top {
        params["top"] = json!(top);
    }
    if let Some(limit) = args.limit {
        params["limit"] = json!(limit);
    }
    if let Some(granularity) = &args.granularity {
        params["granularity"] = json!(granularity);
    }
    if let Some(merge) = args.merge {
        params["merge"] = json!(merge);
    }
    if let Some(exclude) = &args.exclude_list {
        params["exclude"] = json!(exclude);
    }
    let response = send_managed(socket, "network.learn.generate", params)?;
    if let Some(output) = &args.output {
        let rules = response
            .get("rules")
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();
        let fragment = crate::network::learn::render_fragment(&rules);
        std::fs::write(output, fragment)
            .with_context(|| format!("failed to write {}", output.display()))?;
        if !is_json() {
            println!("wrote {} ({} rules)", output.display(), rules.len());
        }
        return Ok(());
    }
    if args.text {
        print!(
            "{}",
            response
                .get("text")
                .and_then(|value| value.as_str())
                .unwrap_or("")
        );
        return Ok(());
    }
    if is_json() {
        return emit_json(response);
    }
    let names = response
        .get("names")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if names.is_empty() {
        println!("{}/{}: nothing to generate", args.sandbox, args.workspace);
        return Ok(());
    }
    println!("names:");
    for name in &names {
        println!("  {}", name.as_str().unwrap_or("?"));
    }
    println!("rules:");
    for rule in response
        .get("rules")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default()
    {
        let ports = rule
            .get("ports")
            .and_then(|value| value.as_array())
            .map(|ports| {
                ports
                    .iter()
                    .filter_map(|port| port.as_u64().map(|port| port.to_string()))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let matcher = ["domains", "urls"]
            .iter()
            .filter_map(|key| {
                rule.get(key)
                    .and_then(|value| value.as_array())
                    .and_then(|values| values.first())
                    .and_then(|value| value.as_str())
            })
            .next()
            .unwrap_or("?");
        println!(
            "  {}: allow {}{}",
            rule.get("id")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            matcher,
            if ports.is_empty() {
                String::new()
            } else {
                format!(" ports {ports}")
            },
        );
    }
    let excluded = response
        .get("excluded")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if !excluded.is_empty() {
        println!("excluded:");
        for entry in &excluded {
            println!(
                "  {}: {}",
                entry
                    .get("name")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?"),
                entry
                    .get("reason")
                    .and_then(|value| value.as_str())
                    .unwrap_or("?"),
            );
        }
    }
    Ok(())
}
