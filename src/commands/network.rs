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
    NetworkCommands, NetworkExplainArgs, NetworkLogArgs, NetworkMonitorArgs, NetworkSummaryArgs,
    NetworkValidateArgs,
};

pub(crate) fn run_network_command(socket: &Path, command: NetworkCommands) -> Result<()> {
    match command {
        NetworkCommands::Validate(args) => run_validate(args),
        NetworkCommands::Explain(args) => run_explain(args),
        NetworkCommands::Monitor(args) => run_monitor(socket, args),
        NetworkCommands::Log(args) => run_log(socket, args),
        NetworkCommands::Summary(args) => run_summary(socket, args),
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

fn run_validate(args: NetworkValidateArgs) -> Result<()> {
    let bundle = parse_policy_file(&args.file)?;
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
    let bundle = parse_policy_file(&args.file)?;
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

fn parse_policy_file(path: &Path) -> Result<RawPolicyBundle> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let bundle = match path.extension().and_then(|extension| extension.to_str()) {
        Some("toml") => toml::from_str(&content)
            .with_context(|| format!("failed to parse {} as TOML", path.display()))?,
        Some("json") => serde_json::from_str(&content)
            .with_context(|| format!("failed to parse {} as JSON", path.display()))?,
        other => {
            return Err(policy_error(format!(
                "unsupported policy file extension {other:?}; use .toml or .json"
            )))
        }
    };
    Ok(bundle)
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
