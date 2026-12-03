use std::path::Path;

use anyhow::{anyhow, Context, Result};
use serde_json::json;

use crate::cli::TemplateCommands;

use super::{emit_json, is_json, send_managed};

pub(crate) fn run_template_command(socket: &Path, command: TemplateCommands) -> Result<()> {
    match command {
        TemplateCommands::Build(args) => {
            let response = if let Some(file) = &args.file {
                let template = std::fs::read_to_string(file)
                    .with_context(|| format!("failed to read {}", file.display()))?;
                send_managed(
                    socket,
                    "template.build_file",
                    json!({
                        "sandbox": args.sandbox,
                        "template": template,
                        "params": cli_params(&args.params)?,
                        "scope": args.scope,
                    }),
                )?
            } else {
                if !args.params.is_empty() {
                    anyhow::bail!("--param applies to --file builds only");
                }
                let workspace = args
                    .workspace
                    .as_deref()
                    .ok_or_else(|| anyhow!("template build requires <workspace> or --file"))?;
                let name = args
                    .name
                    .as_deref()
                    .ok_or_else(|| anyhow!("template build requires --name"))?;
                send_managed(
                    socket,
                    "template.build",
                    json!({
                        "sandbox": args.sandbox,
                        "workspace": workspace,
                        "name": name,
                        "version": args.version.as_deref().unwrap_or("1"),
                        "scope": args.scope,
                    }),
                )?
            };
            if is_json() {
                return emit_json(response);
            }
            let template: crate::workspace::TemplateManifest = serde_json::from_value(response)?;
            println!("built template {}@{}", template.name, template.version);
            Ok(())
        }
        TemplateCommands::List(args) => {
            let response = send_managed(socket, "template.list", json!({ "scope": args.scope }))?;
            if is_json() {
                return emit_json(response);
            }
            let templates: Vec<crate::workspace::TemplateManifest> =
                serde_json::from_value(response)?;
            if templates.is_empty() {
                println!("no templates");
            }
            for template in templates {
                println!(
                    "{}@{} ({})",
                    template.name, template.version, template.scope
                );
            }
            Ok(())
        }
        TemplateCommands::Show(args) => {
            let response = send_managed(
                socket,
                "template.get",
                json!({
                    "name": args.name,
                    "version": args.version,
                    "scope": args.scope,
                }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!("{}", serde_json::to_string_pretty(&response)?);
            Ok(())
        }
        TemplateCommands::Instantiate(args) => {
            let response = send_managed(
                socket,
                "template.instantiate",
                json!({
                    "sandbox": args.sandbox,
                    "name": args.name,
                    "version": args.version,
                    "workspace": args.new_name,
                    "scope": args.scope,
                }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!(
                "created workspace {} from template {}@{}",
                args.new_name, args.name, args.version
            );
            Ok(())
        }
        TemplateCommands::Remove(args) => {
            let response = send_managed(
                socket,
                "template.remove",
                json!({
                    "name": args.name,
                    "version": args.version,
                    "scope": args.scope,
                }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!("removed template {}@{}", args.name, args.version);
            Ok(())
        }
    }
}

fn cli_params(raw: &[String]) -> Result<serde_json::Value> {
    let mut params = serde_json::Map::new();
    for entry in raw {
        let (key, value) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("--param '{entry}' must use KEY=VALUE"))?;
        if key.trim().is_empty() {
            anyhow::bail!("--param '{entry}' must use KEY=VALUE");
        }
        params.insert(
            key.to_string(),
            serde_json::Value::String(value.to_string()),
        );
    }
    Ok(serde_json::Value::Object(params))
}
