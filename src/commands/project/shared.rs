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
            let usage = client
                .get(&format!("/v1/projects/{}/usage", args.name))
                .context("project usage")?;
            if is_json() {
                return emit_json(usage);
            }
            println!("{}", serde_json::to_string_pretty(&usage)?);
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
