use std::path::Path;

use anyhow::Result;
use serde_json::json;

use crate::cli::SandboxTemplateCommands;

use super::{emit_json, is_json, send_managed};

pub(crate) fn run_sandbox_template_command(
    socket: &Path,
    command: SandboxTemplateCommands,
) -> Result<()> {
    match command {
        SandboxTemplateCommands::Build(args) => {
            let response = send_managed(
                socket,
                "sandbox.template.build",
                json!({ "sandbox": args.sandbox, "name": args.name }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!(
                "built sandbox template {} ({})",
                response["name"].as_str().unwrap_or("?"),
                response["digest"].as_str().unwrap_or("?"),
            );
            Ok(())
        }
        SandboxTemplateCommands::List => {
            let response = send_managed(socket, "sandbox.template.list", json!({}))?;
            if is_json() {
                return emit_json(response);
            }
            let templates = response.as_array().cloned().unwrap_or_default();
            if templates.is_empty() {
                println!("no sandbox templates");
            }
            for template in templates {
                println!(
                    "{} ({})",
                    template["name"].as_str().unwrap_or("?"),
                    template["digest"].as_str().unwrap_or("?")
                );
            }
            Ok(())
        }
        SandboxTemplateCommands::Remove(args) => {
            send_managed(
                socket,
                "sandbox.template.remove",
                json!({ "name": args.name }),
            )?;
            if is_json() {
                return emit_json(json!({ "removed": true, "name": args.name }));
            }
            println!("removed sandbox template {}", args.name);
            Ok(())
        }
    }
}
