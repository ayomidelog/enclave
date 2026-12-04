//! Offline network policy commands: `validate` and `explain` against a file.
//!
//! These never touch the daemon; they compile with default admin flags and
//! evaluate with no lists, so they answer "what would this document do"
//! rather than "what does the running workspace enforce".

use std::path::Path;

use anyhow::{Context, Result};
use enclave_netpolicy::compiler::{compile, CompiledPolicy, RawPolicyBundle};
use enclave_netpolicy::decide::{decide, Decision, EmptyLists, RequestCtx, Tier, Verdict};
use enclave_netpolicy::name::normalize_name;
use enclave_netpolicy::policy::AdminFlags;
use enclave_netpolicy::rule::Protocol;
use enclave_netpolicy::url::{HostRef, RequestUrl};
use enclave_protocol::{ApiError, ErrorCode};
use serde_json::json;

use super::{emit_json, is_json};
use crate::cli::{NetworkCommands, NetworkExplainArgs, NetworkValidateArgs};

pub(crate) fn run_network_command(command: NetworkCommands) -> Result<()> {
    match command {
        NetworkCommands::Validate(args) => run_validate(args),
        NetworkCommands::Explain(args) => run_explain(args),
    }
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
    let ctx = build_request_ctx(
        &args.target,
        args.method.as_deref(),
        args.port,
        args.ip,
        args.tier.as_deref(),
    )?;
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
    let admin = AdminFlags {
        allow_suffix_wildcards: false,
    };
    compile(bundle, admin).map_err(|error| error.to_string())
}

fn build_request_ctx(
    target: &str,
    method: Option<&str>,
    port: Option<u16>,
    ip: Option<std::net::IpAddr>,
    tier: Option<&str>,
) -> Result<RequestCtx> {
    let literal_ip = target.parse::<std::net::IpAddr>().ok();
    let url = if target.contains("://") {
        Some(RequestUrl::parse(target).map_err(|error| policy_error(error.to_string()))?)
    } else {
        None
    };
    let name = match &url {
        Some(url) => match &url.host {
            HostRef::Name(name) => Some(name.clone()),
            HostRef::Ip(_) => None,
        },
        None if literal_ip.is_some() => None,
        None => Some(normalize_name(target).map_err(|error| policy_error(error.to_string()))?),
    };
    let tier = match tier {
        Some("t1") => Tier::T1,
        Some("t2") => Tier::T2,
        Some("t3") => Tier::T3,
        Some("t4") => Tier::T4,
        Some(other) => return Err(policy_error(format!("unknown tier '{other}'"))),
        None => {
            if url.is_some() {
                Tier::T4
            } else if literal_ip.is_some() {
                Tier::T1
            } else {
                Tier::T2
            }
        }
    };
    let protocol = match (&url, tier) {
        (Some(_), _) | (None, Tier::T3) | (None, Tier::T4) => Some(Protocol::Tcp),
        _ => None,
    };
    Ok(RequestCtx {
        tier,
        protocol,
        dst_ip: ip.or(literal_ip),
        dst_port: port,
        name,
        url,
        method: method.map(|method| method.to_ascii_uppercase()),
        host_local_allowed: false,
    })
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
