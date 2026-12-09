use std::path::Path;

use anyhow::{Context, Result};
use enclave_client::Client;
use serde_json::json;

use crate::cli::{
    SharedProjectCeilingArgs, SharedProjectCommands, SharedProjectCreateArgs,
    SharedProjectMemberArgs, SharedProjectRoleArgs,
};

use super::super::{emit_json, is_json};

pub(super) fn run(socket: &Path, command: SharedProjectCommands) -> Result<()> {
    match command {
        SharedProjectCommands::List => {
            let client = client(socket, "project.list")?;
            let projects = client.get("/v1/projects").context("list projects")?;
            if is_json() {
                return emit_json(projects);
            }
            let entries = projects.as_array().cloned().unwrap_or_default();
            if entries.is_empty() {
                println!("no projects");
            }
            for project in entries {
                print_project(&project);
            }
            Ok(())
        }
        SharedProjectCommands::Show(args) => {
            validate(&args.name)?;
            let client = client(socket, "project.get")?;
            let project = client
                .get(&format!("/v1/projects/{}", args.name))
                .context("show project")?;
            if is_json() {
                return emit_json(project);
            }
            println!("{}", serde_json::to_string_pretty(&project)?);
            Ok(())
        }
        SharedProjectCommands::Usage(args) => {
            validate(&args.name)?;
            let client = client(socket, "project.get")?;
            if !args.history {
                if args.from.is_some() || args.to.is_some() {
                    anyhow::bail!("--from/--to need --history");
                }
                let usage = client
                    .get(&format!("/v1/projects/{}/usage", args.name))
                    .context("project usage")?;
                if is_json() {
                    return emit_json(usage);
                }
                println!("{}", serde_json::to_string_pretty(&usage)?);
                return Ok(());
            }
            let mut path = format!(
                "/v1/projects/{}/usage/history?granularity={}",
                args.name, args.granularity
            );
            if let Some(from) = &args.from {
                path.push_str(&format!("&from={}", url_encode(from)));
            }
            if let Some(to) = &args.to {
                path.push_str(&format!("&to={}", url_encode(to)));
            }
            let history = client.get(&path).context("project usage history")?;
            if is_json() {
                return emit_json(history);
            }
            print_usage_history(&history);
            Ok(())
        }
        SharedProjectCommands::Create(args) => create(socket, args),
        SharedProjectCommands::Remove(args) => {
            validate(&args.name)?;
            let client = client(socket, "project.remove")?;
            let removed = client
                .delete(&format!("/v1/projects/{}", args.name))
                .context("remove project")?;
            if is_json() {
                return emit_json(removed);
            }
            println!("removed project {}", args.name);
            Ok(())
        }
        SharedProjectCommands::SetRole(args) => set_role(socket, args),
        SharedProjectCommands::RemoveRole(args) => remove_role(socket, args),
        SharedProjectCommands::GetCeiling(args) => {
            validate(&args.name)?;
            let client = client(socket, "project.ceiling")?;
            let ceiling = client
                .get(&format!("/v1/projects/{}/ceiling", args.name))
                .context("show network ceiling")?;
            if is_json() {
                return emit_json(ceiling);
            }
            println!("{}", serde_json::to_string_pretty(&ceiling)?);
            Ok(())
        }
        SharedProjectCommands::SetCeiling(args) => set_ceiling(socket, args),
    }
}

fn set_ceiling(socket: &Path, args: SharedProjectCeilingArgs) -> Result<()> {
    validate(&args.name)?;
    let client = client(socket, "project.ceiling")?;
    let ceiling = client
        .put(
            &format!("/v1/projects/{}/ceiling", args.name),
            Some(&json!({
                "denied_presets": args.deny_preset,
                "deny_default_allow": args.deny_default_allow,
                "allow_domains": args.allow_domains,
                "allow_cidrs": args.allow_cidrs,
            })),
        )
        .context("set network ceiling")?;
    if is_json() {
        return emit_json(ceiling);
    }
    println!("updated network ceiling for project {}", args.name);
    Ok(())
}

fn create(socket: &Path, args: SharedProjectCreateArgs) -> Result<()> {
    let client = client(socket, "project.create")?;
    let mut body = json!({ "name": args.name });
    if let Some(limit) = args.max_workspaces {
        body["max_workspaces"] = json!(limit);
    }
    if let Some(limit) = args.max_running_workspaces {
        body["max_running_workspaces"] = json!(limit);
    }
    if let Some(limit) = args.max_requests_per_minute {
        body["max_requests_per_minute"] = json!(limit);
    }
    if let Some(limit) = args.max_memory_mb {
        body["max_memory_mb"] = json!(limit);
    }
    if let Some(limit) = args.max_disk_mb {
        body["max_disk_mb"] = json!(limit);
    }
    if let Some(limit) = args.max_cpu_percent {
        body["max_cpu_percent"] = json!(limit);
    }
    if let Some(limit) = args.max_processes {
        body["max_processes"] = json!(limit);
    }
    if let Some(limit) = args.max_snapshots {
        body["max_snapshots"] = json!(limit);
    }
    if let Some(limit) = args.max_templates {
        body["max_templates"] = json!(limit);
    }
    let project = client
        .post("/v1/projects", Some(&body))
        .context("create project")?;
    if is_json() {
        return emit_json(project);
    }
    print_project(&project);
    Ok(())
}

fn set_role(socket: &Path, args: SharedProjectRoleArgs) -> Result<()> {
    validate(&args.member.name)?;
    let client = client(socket, "project.role")?;
    let path = format!(
        "/v1/projects/{}/members/{}",
        args.member.name, args.member.uid
    );
    let project = client
        .put(&path, Some(&json!({ "role": args.role })))
        .context("set project role")?;
    if is_json() {
        return emit_json(project);
    }
    print_project(&project);
    Ok(())
}

fn remove_role(socket: &Path, args: SharedProjectMemberArgs) -> Result<()> {
    validate(&args.name)?;
    let client = client(socket, "project.role")?;
    let path = format!("/v1/projects/{}/members/{}", args.name, args.uid);
    let project = client.delete(&path).context("remove project role")?;
    if is_json() {
        return emit_json(project);
    }
    print_project(&project);
    Ok(())
}

fn client(socket: &Path, action: &str) -> Result<Client> {
    super::super::daemon::ensure_daemon_running_for_action(socket, action)?;
    Ok(Client::new(socket))
}

fn validate(name: &str) -> Result<()> {
    crate::project::validate_shared_project_name(name)
}

fn print_project(project: &serde_json::Value) {
    let name = project
        .get("name")
        .and_then(|value| value.as_str())
        .unwrap_or("?");
    let sandboxes = project
        .get("usage")
        .and_then(|usage| usage.get("total_sandboxes"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let workspaces = project
        .get("usage")
        .and_then(|usage| usage.get("total_workspaces"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let members = project
        .get("members")
        .and_then(|members| members.as_object())
        .map(|members| members.len())
        .unwrap_or(0);
    let quotas = project.get("quotas").cloned().unwrap_or_default();
    println!(
        "{name}  sandboxes={sandboxes} workspaces={workspaces} members={members} quotas={quotas}"
    );
}

/// Percent-encode a query value. RFC 3339 timestamps carry `+` for a numeric
/// offset, which a query string would read as a space, so everything outside
/// the unreserved set plus `:`/`/` goes through as `%XX`.
fn url_encode(raw: &str) -> String {
    let mut encoded = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':' | b'/') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn print_usage_history(history: &serde_json::Value) {
    let buckets = history.as_array().cloned().unwrap_or_default();
    if buckets.is_empty() {
        println!("no usage samples in range");
        return;
    }
    println!("START  SAMPLES  WS_AVG  WS_MAX  MEM_MB_AVG  CPU_PCT_AVG  DISK_MB_AVG");
    for bucket in buckets {
        let start = bucket
            .get("start")
            .and_then(|value| value.as_str())
            .unwrap_or("?");
        let samples = bucket
            .get("samples")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        let ws_avg = bucket
            .get("workspaces_avg")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.0);
        let ws_max = bucket
            .get("workspaces_max")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        let mem_mb = bucket
            .get("memory_bytes_avg")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.0)
            / 1024.0
            / 1024.0;
        let cpu = bucket
            .get("cpu_percent_avg")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.0);
        let disk_mb = bucket
            .get("disk_bytes_avg")
            .and_then(|value| value.as_f64())
            .unwrap_or(0.0)
            / 1024.0
            / 1024.0;
        println!("{start}  {samples}  {ws_avg:.1}  {ws_max}  {mem_mb:.1}  {cpu:.1}  {disk_mb:.1}");
    }
}
