use anyhow::Result;

use crate::cli::ProjectCommands;

use super::super::{emit_json, is_json};

pub(super) fn run(command: ProjectCommands) -> Result<()> {
    match command {
        ProjectCommands::Create(args) => {
            let project = crate::project::create(&args.name)?;
            if is_json() {
                return emit_json(serde_json::to_value(project)?);
            }
            println!("created project {}", project.name);
            println!("socket: {}", project.socket_path.display());
            println!("state: {}", project.state_dir.display());
            Ok(())
        }
        ProjectCommands::List => {
            let projects = crate::project::list()?;
            if is_json() {
                return emit_json(serde_json::to_value(projects)?);
            }
            if projects.is_empty() {
                println!("no projects");
            }
            for project in projects {
                println!("{}  {}", project.name, project.socket_path.display());
            }
            Ok(())
        }
        ProjectCommands::Show(args) => {
            let project = crate::project::get(&args.name)?;
            if is_json() {
                return emit_json(serde_json::to_value(project)?);
            }
            println!("{}", serde_json::to_string_pretty(&project)?);
            Ok(())
        }
        ProjectCommands::Start(args) => {
            let project = crate::project::start(&args.name)?;
            if is_json() {
                return emit_json(serde_json::to_value(project)?);
            }
            println!("project {} daemon started", project.name);
            Ok(())
        }
        ProjectCommands::Shutdown(args) => {
            let project = crate::project::get(&args.name)?;
            let client = enclave_client::Client::new(&project.socket_path);
            let mut body = serde_json::json!({
                "mode": args.mode,
                "timeout_ms": args.timeout_ms,
                "wait": args.wait,
            });
            if let Some(wait_ms) = args.wait_for_leases_ms {
                body["wait_for_leases_ms"] = serde_json::json!(wait_ms);
            }
            let result = client.post("/v1/project/shutdown", Some(&body))?;
            if is_json() {
                return emit_json(result);
            }
            print_shutdown(&args.name, &result);
            Ok(())
        }
        ProjectCommands::Destroy(args) => {
            crate::project::destroy(&args.name)?;
            if is_json() {
                return emit_json(serde_json::json!({ "removed": true, "name": args.name }));
            }
            println!("destroyed project {}", args.name);
            Ok(())
        }
        ProjectCommands::Shared(_) => unreachable!("shared projects are dispatched separately"),
    }
}

fn print_shutdown(name: &str, result: &serde_json::Value) {
    print!("{}", render_shutdown(name, result));
}

fn render_shutdown(name: &str, result: &serde_json::Value) -> String {
    let mut out = String::new();
    let mode = result["mode"].as_str().unwrap_or("-");
    out.push_str(&format!("project {name} shutdown ({mode})\n"));
    for entry in result["results"].as_array().cloned().unwrap_or_default() {
        let target = match (entry["sandbox"].as_str(), entry["workspace"].as_str()) {
            (Some(sandbox), Some(workspace)) => format!("{sandbox}/{workspace}"),
            (Some(sandbox), None) => sandbox.to_string(),
            _ => "-".to_string(),
        };
        let state = entry["state"].as_str().unwrap_or("-");
        match entry.get("error") {
            Some(error) => out.push_str(&format!(
                "  {target}: {state} ({}: {})\n",
                error["code"].as_str().unwrap_or("-"),
                error["message"].as_str().unwrap_or("-")
            )),
            None => out.push_str(&format!("  {target}: {state}\n")),
        }
    }
    let remaining = result["remaining"].as_array().cloned().unwrap_or_default();
    if remaining.is_empty() {
        out.push_str("nothing remains\n");
    } else {
        out.push_str("remaining:\n");
        for entry in remaining {
            match (entry["sandbox"].as_str(), entry["workspace"].as_str()) {
                (Some(sandbox), Some(workspace)) => {
                    out.push_str(&format!("  {sandbox}/{workspace}\n"));
                }
                (Some(sandbox), None) => out.push_str(&format!("  {sandbox}\n")),
                _ => out.push_str("  -\n"),
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "../../../tests/src/commands/project/dedicated.rs"]
mod tests;
