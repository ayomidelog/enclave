//! Offline network policy commands: `validate` and `explain` against a file.
//!
//! These never touch the daemon; they compile with default admin flags and
//! evaluate with no lists, so they answer "what would this document do"
//! rather than "what does the running workspace enforce".

use std::path::Path;

use anyhow::{Context, Result};
use enclave_netpolicy::compiler::{compile, CompiledPolicy, RawPolicyBundle};
use enclave_netpolicy::decide::{decide, request_ctx, Decision, EmptyLists, Tier, Verdict};
use enclave_netpolicy::policy::AdminFlags;
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::json;

use super::{emit_json, is_json, send_managed};
use crate::cli::{
    NetworkAllowArgs, NetworkCommands, NetworkDenyArgs, NetworkDriftArgs, NetworkExplainArgs,
    NetworkLogArgs, NetworkModeArgs, NetworkMonitorArgs, NetworkPresetCommand,
    NetworkPresetShowArgs, NetworkRuleCommand, NetworkRuleRemoveArgs, NetworkSetArgs,
    NetworkShowArgs, NetworkSummaryArgs, NetworkValidateArgs,
};

pub(crate) fn run_network_command(socket: &Path, command: NetworkCommands) -> Result<()> {
    match command {
        NetworkCommands::Validate(args) => run_validate(args),
        NetworkCommands::Explain(args) => run_explain(args),
        NetworkCommands::Monitor(args) => run_monitor(socket, args),
        NetworkCommands::Log(args) => run_log(socket, args),
        NetworkCommands::Summary(args) => run_summary(socket, args),
        NetworkCommands::Show(args) => run_show(socket, args),
        NetworkCommands::Set(args) => run_set(socket, args),
        NetworkCommands::Allow(args) => run_allow(socket, args),
        NetworkCommands::Deny(args) => run_deny(socket, args),
        NetworkCommands::Rule { command } => match command {
            NetworkRuleCommand::Remove(args) => run_rule_remove(socket, args),
        },
        NetworkCommands::Mode(args) => run_mode(socket, args),
        NetworkCommands::Drift(args) => run_drift(socket, args),
        NetworkCommands::Preset { command } => match command {
            NetworkPresetCommand::List => run_preset_list(),
            NetworkPresetCommand::Show(args) => run_preset_show(args),
        },
    }
}

fn run_monitor(socket: &Path, args: NetworkMonitorArgs) -> Result<()> {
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

fn run_log(socket: &Path, args: NetworkLogArgs) -> Result<()> {
    let response = send_managed(
        socket,
        "network.log",
        json!({
            "sandbox": args.sandbox,
            "workspace": args.workspace,
            "verdict": args.verdict,
            "name": args.name,
            "since_seq": args.since_seq,
            "limit": args.limit,
        }),
    )?;
    if is_json() {
        return emit_json(response);
    }
    let entries = response
        .get("entries")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    if entries.is_empty() {
        println!("no decision log entries");
        return Ok(());
    }
    let mut ordered = entries;
    ordered.sort_by_key(|entry| entry.get("seq").and_then(serde_json::Value::as_u64));
    for entry in &ordered {
        println!("{}", render_log_entry(entry));
    }
    Ok(())
}

fn render_log_entry(entry: &serde_json::Value) -> String {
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

fn run_summary(socket: &Path, args: NetworkSummaryArgs) -> Result<()> {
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
    Ok(())
}

fn run_show(socket: &Path, args: NetworkShowArgs) -> Result<()> {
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
                    "  {} {} {} ({})",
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

fn render_rule(rule: &serde_json::Value) -> String {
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

fn run_set(socket: &Path, args: NetworkSetArgs) -> Result<()> {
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

fn report_set(sandbox: &str, workspace: &str, response: &serde_json::Value) -> Result<()> {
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

fn run_allow(socket: &Path, args: NetworkAllowArgs) -> Result<()> {
    let rule = build_rule(
        "allow",
        args.id,
        args.domains,
        args.url,
        args.port,
        args.protocol,
        args.method,
        args.comment,
        args.for_,
    )?;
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

fn run_deny(socket: &Path, args: NetworkDenyArgs) -> Result<()> {
    let rule = build_rule(
        "deny",
        args.id,
        args.domains,
        args.url,
        args.port,
        args.protocol,
        args.method,
        args.comment,
        None,
    )?;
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

#[allow(clippy::too_many_arguments)]
fn build_rule(
    action: &str,
    id: Option<String>,
    domains: Vec<String>,
    urls: Vec<String>,
    ports: Vec<u16>,
    protocol: Option<String>,
    methods: Vec<String>,
    comment: Option<String>,
    for_: Option<String>,
) -> Result<serde_json::Value> {
    if domains.is_empty() && urls.is_empty() {
        return Err(policy_error(
            "allow/deny needs at least one domain or --url".to_string(),
        ));
    }
    let expires_at = for_
        .map(|duration| {
            let seconds = parse_duration(&duration)?;
            let at = chrono::Utc::now() + chrono::Duration::seconds(seconds);
            Ok::<_, anyhow::Error>(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        })
        .transpose()?;
    Ok(json!({
        "id": id,
        "action": action,
        "domains": domains,
        "urls": urls,
        "ports": ports,
        "protocol": protocol,
        "methods": methods,
        "comment": comment,
        "expires_at": expires_at,
    }))
}

fn parse_duration(text: &str) -> Result<i64> {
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

fn report_rule_change(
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

fn run_rule_remove(socket: &Path, args: NetworkRuleRemoveArgs) -> Result<()> {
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

fn run_mode(socket: &Path, args: NetworkModeArgs) -> Result<()> {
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

fn run_drift(socket: &Path, args: NetworkDriftArgs) -> Result<()> {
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
    Ok(())
}

fn run_preset_list() -> Result<()> {
    let presets = enclave_netpolicy::preset::PRESETS;
    if is_json() {
        let entries: Vec<_> = presets
            .iter()
            .map(|preset| {
                json!({
                    "name": preset.name,
                    "version": preset.version,
                    "description": preset.description,
                })
            })
            .collect();
        return emit_json(json!(entries));
    }
    for preset in presets {
        println!(
            "{} v{} - {}",
            preset.name, preset.version, preset.description
        );
    }
    Ok(())
}

fn run_preset_show(args: NetworkPresetShowArgs) -> Result<()> {
    let Some(preset) = enclave_netpolicy::preset::preset(&args.name) else {
        return Err(policy_error(format!("unknown preset '{}'", args.name)));
    };
    let bundle = (preset.bundle)();
    if is_json() {
        return emit_json(json!({
            "name": preset.name,
            "version": preset.version,
            "description": preset.description,
            "policy": bundle,
        }));
    }
    println!(
        "{} v{} - {}",
        preset.name, preset.version, preset.description
    );
    if let Some(layer) = bundle
        .layers
        .get(&enclave_netpolicy::policy::Layer::Workspace)
    {
        println!("default: {:?}", layer.default);
        for rule in &layer.rules {
            println!(
                "  {}",
                render_rule(&serde_json::to_value(rule).expect("rule json"))
            );
        }
    }
    Ok(())
}

fn run_validate(args: NetworkValidateArgs) -> Result<()> {
    let (bundle, _provenance) = parse_policy_file(&args.file)?;
    match compile_bundle(bundle) {
        Ok(compiled) => {
            let warnings: Vec<_> = compiled
                .report
                .diagnostics
                .iter()
                .filter(|diagnostic| {
                    diagnostic.severity == enclave_netpolicy::compiler::Severity::Warning
                })
                .collect();
            if is_json() {
                return emit_json(json!({
                    "valid": true,
                    "file": args.file,
                    "digest": compiled.report.digest,
                    "report": compiled.report,
                }));
            }
            println!(
                "{} is valid (digest {})",
                args.file.display(),
                short_digest(&compiled.report.digest)
            );
            for warning in warnings {
                println!("warning [{}]: {}", warning.code, warning.message);
            }
            Ok(())
        }
        Err(error) => {
            if is_json() {
                emit_json(json!({
                    "valid": false,
                    "file": args.file,
                    "error": error.to_string(),
                }))?;
                std::process::exit(2);
            }
            Err(policy_error(error.to_string()))
        }
    }
}

fn run_explain(args: NetworkExplainArgs) -> Result<()> {
    let (bundle, _provenance) = parse_policy_file(&args.file)?;
    let compiled = compile_bundle(bundle).map_err(|error| policy_error(error.to_string()))?;
    let ctx = request_ctx(
        &args.target,
        args.method.as_deref(),
        args.port,
        args.ip,
        args.tier.as_deref(),
    )
    .map_err(|error| policy_error(error.to_string()))?;
    let lists = EmptyLists;
    let decision = decide(&compiled.policy, &ctx, &lists);
    if is_json() {
        return emit_json(json!({
            "decision": decision,
            "digest": compiled.report.digest,
        }));
    }
    let rendered = render_decision_text(&decision);
    print!("{rendered}");
    Ok(())
}

fn parse_policy_file(
    path: &Path,
) -> Result<(
    RawPolicyBundle,
    Option<enclave_netpolicy::policy_file::PresetProvenance>,
)> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("toml") => {
            let file: enclave_netpolicy::policy_file::RawPolicyFile = toml::from_str(&content)
                .with_context(|| format!("failed to parse {} as TOML", path.display()))?;
            file.into_bundle()
                .map_err(|error| policy_error(format!("{}: {error}", path.display())))
        }
        Some("json") => {
            let bundle = serde_json::from_str(&content)
                .with_context(|| format!("failed to parse {} as JSON", path.display()))?;
            Ok((bundle, None))
        }
        other => Err(policy_error(format!(
            "unsupported policy file extension {other:?}; use .toml or .json"
        ))),
    }
}

fn compile_bundle(bundle: RawPolicyBundle) -> Result<CompiledPolicy, String> {
    compile(bundle, AdminFlags::default()).map_err(|error| error.to_string())
}

fn render_decision_text(decision: &Decision) -> String {
    let mut out = String::new();
    let verdict = match decision.verdict {
        Verdict::Allow => "allow",
        Verdict::Deny => "deny",
    };
    let tier = match decision.tier {
        Tier::T1 => "T1",
        Tier::T2 => "T2",
        Tier::T3 => "T3",
        Tier::T4 => "T4",
    };
    let layer = decision
        .terminal
        .layer
        .map(|layer| format!(" [{layer:?}]"))
        .unwrap_or_default()
        .to_lowercase();
    out.push_str(&format!(
        "{verdict} ({tier}) rule '{}'{layer}\n",
        decision.terminal.rule_id
    ));
    for step in &decision.path {
        out.push_str(&format!("  {}: {}\n", step.step, step.result));
    }
    for note in &decision.notes {
        out.push_str(&format!("  note: {note}\n"));
    }
    out
}

fn short_digest(digest: &str) -> &str {
    digest.get(..12).unwrap_or(digest)
}

fn policy_error(message: String) -> anyhow::Error {
    anyhow::Error::new(ApiError::new(ErrorCode::InvalidArgument, message))
}

#[cfg(test)]
#[path = "../../tests/src/commands/network.rs"]
mod tests;
