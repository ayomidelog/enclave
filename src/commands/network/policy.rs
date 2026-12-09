use super::offline::parse_policy_file;
use super::*;

pub(super) fn run_block(socket: &Path, args: NetworkBlockArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.block",
        json!({
            "target": args.target,
            "reason": args.reason,
            "approved_by": args.approved_by,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "blocked {} everywhere ({} workspaces re-applied)",
        args.target,
        response
            .get("workspaces")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    );
    Ok(())
}

pub(super) fn run_show(socket: &Path, args: NetworkShowArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.get",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "effective": args.effective,
            "report": args.report,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let Some(policy) = response.get("policy") else {
        println!(
            "{}/{} has no new-model network policy (legacy model)",
            args.sandbox, args.workspace
        );
        return Ok(());
    };
    let get = |key: &str| {
        policy
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or("?")
    };
    println!(
        "{}/{}: generation {}, mode {}, default {}",
        args.sandbox,
        args.workspace,
        policy
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        get("mode"),
        get("default"),
    );
    if let Some(preset) = policy.get("preset").and_then(|value| value.as_object()) {
        println!(
            "preset: {} v{}",
            preset
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            preset
                .get("version")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        );
    }
    let rules = policy
        .get("rules")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    if rules.is_empty() {
        println!("rules: none");
    } else {
        println!("rules:");
        for rule in &rules {
            println!("  {}", render_rule(rule));
        }
    }
    if let Some(applied) = response.get("applied").and_then(|value| value.as_object()) {
        println!(
            "applied: generation {}, backend {}, at {}",
            applied
                .get("generation")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            applied
                .get("backend")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            applied
                .get("applied_at")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
        );
    }
    if let Some(drift) = response
        .get("preset_drift")
        .and_then(|value| value.as_object())
    {
        println!(
            "drift: preset {} moved v{} -> {}",
            drift
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            drift
                .get("applied_version")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            drift
                .get("current_version")
                .map(|value| value.to_string())
                .unwrap_or_else(|| "removed".to_string()),
        );
    }
    if let Some(effective) = response
        .get("effective")
        .and_then(|value| value.as_object())
    {
        println!(
            "effective default: {}",
            effective
                .get("default")
                .and_then(|value| value.as_str())
                .unwrap_or("?")
        );
        if let Some(rules) = effective.get("rules").and_then(|value| value.as_array()) {
            for rule in rules {
                println!(
                    "  {} {} {} ({}){}",
                    rule.get("id")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    rule.get("action")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    rule.get("tier")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    rule.get("layer")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    if rule
                        .get("expired")
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false)
                    {
                        " [expired]"
                    } else {
                        ""
                    },
                );
            }
        }
    }
    if let Some(report) = response.get("report").and_then(|value| value.as_object()) {
        println!(
            "digest: {}",
            report
                .get("digest")
                .and_then(|value| value.as_str())
                .unwrap_or("?")
        );
        if let Some(diagnostics) = report.get("diagnostics").and_then(|value| value.as_array()) {
            for diagnostic in diagnostics {
                println!(
                    "  [{}] {}: {}",
                    diagnostic
                        .get("severity")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    diagnostic
                        .get("code")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                    diagnostic
                        .get("message")
                        .and_then(|value| value.as_str())
                        .unwrap_or("?"),
                );
            }
        }
    }
    Ok(())
}

pub(super) fn render_rule(rule: &serde_json::Value) -> String {
    let id = rule
        .get("id")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    let action = rule
        .get("action")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    let mut parts = vec![format!("{id} {action}")];
    for (key, label) in [("domains", "domains"), ("urls", "urls"), ("cidrs", "cidrs")] {
        if let Some(items) = rule.get(key).and_then(|value| value.as_array()) {
            if !items.is_empty() {
                let joined = items
                    .iter()
                    .filter_map(|value| {
                        value
                            .as_str()
                            .map(str::to_string)
                            .or_else(|| Some(value.to_string()))
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                parts.push(format!("{label}=[{joined}]"));
            }
        }
    }
    if let Some(ports) = rule.get("ports").and_then(|value| value.as_array()) {
        if !ports.is_empty() {
            let joined = ports
                .iter()
                .map(|port| port.to_string().replace('"', ""))
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("ports=[{joined}]"));
        }
    }
    parts.join(" ")
}

pub(super) fn run_set(socket: &Path, args: NetworkSetArgs) -> Result<()> {
    let (policy, preset_ref) = match (args.preset, args.file) {
        (Some(name), None) => {
            let response = send_managed(
                socket,
                "workspace.network.set",
                json!({
                    "sandbox": args.sandbox,
                    "workspace": args.workspace,
                    "preset": name,
                }),
            )?;
            return report_set(&args.sandbox, &args.workspace, &response);
        }
        (None, Some(file)) => {
            let (bundle, provenance) = parse_policy_file(&file)?;
            let policy = serde_json::to_value(&bundle).expect("bundle serializes");
            let preset_ref = provenance.map(
                |provenance| json!({ "name": provenance.name, "version": provenance.version }),
            );
            (policy, preset_ref)
        }
        _ => unreachable!("clap requires exactly one of --preset and --file"),
    };
    let mut params = json!({
        "sandbox": args.sandbox,
        "workspace": args.workspace,
        "policy": policy,
    });
    if let Some(preset_ref) = preset_ref {
        params["preset_ref"] = preset_ref;
    }
    let response = send_managed(socket, "workspace.network.set", params)?;
    report_set(&args.sandbox, &args.workspace, &response)
}

pub(super) fn report_set(
    sandbox: &str,
    workspace: &str,
    response: &serde_json::Value,
) -> Result<()> {
    if is_json() {
        return emit_json(response.clone());
    }
    println!(
        "{sandbox}/{workspace}: policy generation {} applied (backend {})",
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        response
            .get("backend")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
    );
    Ok(())
}

pub(super) fn run_allow(socket: &Path, args: NetworkAllowArgs) -> Result<()> {
    let rule = build_rule(RuleParts {
        action: "allow",
        id: args.id,
        domains: args.domains,
        urls: args.url,
        cidrs: args.cidr,
        ports: args.port,
        protocol: args.protocol,
        methods: args.method,
        comment: args.comment,
        for_: args.for_,
        labels: args.label,
        enforcement: args.enforcement,
    })?;
    let response = send_managed(
        socket,
        "workspace.network.rules.add",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "rule": rule,
        }),
    )?;
    report_rule_change(&args.sandbox, &args.workspace, "allowed", &response)
}

pub(super) fn run_deny(socket: &Path, args: NetworkDenyArgs) -> Result<()> {
    let rule = build_rule(RuleParts {
        action: "deny",
        id: args.id,
        domains: args.domains,
        urls: args.url,
        cidrs: args.cidr,
        ports: args.port,
        protocol: args.protocol,
        methods: args.method,
        comment: args.comment,
        for_: args.for_,
        labels: args.label,
        enforcement: args.enforcement,
    })?;
    let response = send_managed(
        socket,
        "workspace.network.rules.add",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "rule": rule,
        }),
    )?;
    report_rule_change(&args.sandbox, &args.workspace, "denied", &response)
}

pub(super) struct RuleParts {
    pub(super) action: &'static str,
    pub(super) id: Option<String>,
    pub(super) domains: Vec<String>,
    pub(super) urls: Vec<String>,
    pub(super) cidrs: Vec<String>,
    pub(super) ports: Vec<u16>,
    pub(super) protocol: Option<String>,
    pub(super) methods: Vec<String>,
    pub(super) comment: Option<String>,
    pub(super) for_: Option<String>,
    pub(super) labels: Vec<String>,
    pub(super) enforcement: Option<String>,
}

pub(super) fn build_rule(parts: RuleParts) -> Result<serde_json::Value> {
    if parts.domains.is_empty() && parts.urls.is_empty() && parts.cidrs.is_empty() {
        return Err(policy_error(
            "allow/deny needs at least one domain, --url, or --cidr".to_string(),
        ));
    }
    let expires_at = parts
        .for_
        .map(|duration| {
            let seconds = parse_duration(&duration)?;
            let at = chrono::Utc::now() + chrono::Duration::seconds(seconds);
            Ok::<_, anyhow::Error>(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        })
        .transpose()?;
    let mut labels = serde_json::Map::new();
    for label in &parts.labels {
        let (key, value) = label
            .split_once('=')
            .ok_or_else(|| policy_error(format!("bad --label '{label}'; use key=value")))?;
        if key.is_empty() {
            return Err(policy_error(format!(
                "bad --label '{label}'; use key=value"
            )));
        }
        labels.insert(
            key.to_string(),
            serde_json::Value::String(value.to_string()),
        );
    }
    Ok(json!({
        "id": parts.id,
        "action": parts.action,
        "domains": parts.domains,
        "urls": parts.urls,
        "cidrs": parts.cidrs,
        "ports": parts.ports,
        "protocol": parts.protocol,
        "methods": parts.methods,
        "comment": parts.comment,
        "expires_at": expires_at,
        "labels": labels,
        "enforcement": parts.enforcement,
    }))
}

pub(super) fn parse_duration(text: &str) -> Result<i64> {
    let (number, unit) = text.split_at(
        text.find(|character: char| !character.is_ascii_digit())
            .ok_or_else(|| {
                policy_error(format!("bad duration '{text}'; use like 15m, 1h, 30s, 2d"))
            })?,
    );
    let number: i64 = number
        .parse()
        .map_err(|_| policy_error(format!("bad duration '{text}'; use like 15m, 1h, 30s, 2d")))?;
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => {
            return Err(policy_error(format!(
                "bad duration '{text}'; use like 15m, 1h, 30s, 2d"
            )))
        }
    };
    Ok(number * factor)
}

pub(super) fn report_rule_change(
    sandbox: &str,
    workspace: &str,
    verb: &str,
    response: &serde_json::Value,
) -> Result<()> {
    if is_json() {
        return emit_json(response.clone());
    }
    println!(
        "{sandbox}/{workspace}: {verb} (rule {}, generation {})",
        response
            .get("rule_id")
            .and_then(|value| value.as_str())
            .unwrap_or("?"),
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    );
    Ok(())
}

pub(super) fn run_rule_remove(socket: &Path, args: NetworkRuleRemoveArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.rules.remove",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "rule_id": args.id,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}/{}: removed rule {} (generation {})",
        args.sandbox,
        args.workspace,
        args.id,
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    );
    Ok(())
}

pub(super) fn run_mode(socket: &Path, args: NetworkModeArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.mode",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "mode": args.mode,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    println!(
        "{}/{}: mode {} (generation {})",
        args.sandbox,
        args.workspace,
        args.mode,
        response
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    );
    Ok(())
}

pub(super) fn run_drift(socket: &Path, args: NetworkDriftArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "workspace.network.get",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    match response.get("preset_drift") {
        Some(drift) => println!(
            "{}/{}: preset {} drifted (applied v{}, shipping {})",
            args.sandbox,
            args.workspace,
            drift
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("?"),
            drift
                .get("applied_version")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            drift
                .get("current_version")
                .map(|value| value.to_string())
                .unwrap_or_else(|| "removed".to_string()),
        ),
        None => println!("{}/{}: no preset drift", args.sandbox, args.workspace),
    }
    match response.get("template_drift") {
        Some(drift) if !drift.is_null() => {
            let drifted = drift
                .get("drifted")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let moved = drift
                .get("digest_moved")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if drifted || moved {
                println!(
                    "{}/{}: template {} drifted (pinned {}, latest {}{})",
                    args.sandbox,
                    args.workspace,
                    drift
                        .get("template")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?"),
                    drift.get("pinned").and_then(|v| v.as_str()).unwrap_or("?"),
                    drift.get("latest").and_then(|v| v.as_str()).unwrap_or("?"),
                    if moved { "; pinned content moved" } else { "" },
                );
            } else {
                println!(
                    "{}/{}: template pinned (no drift)",
                    args.sandbox, args.workspace
                );
            }
        }
        _ => println!("{}/{}: no template pinned", args.sandbox, args.workspace),
    }
    Ok(())
}
