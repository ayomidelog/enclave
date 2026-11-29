use std::path::Path;

use anyhow::Result;
use serde_json::json;

use crate::cli::TemplateCommands;

use super::{emit_json, is_json, send_managed};

pub(crate) fn run_template_command(socket: &Path, command: TemplateCommands) -> Result<()> {
    match command {
        TemplateCommands::Build(args) => {
            let response = send_managed(
                socket,
                "template.build",
                json!({
                    "sandbox": args.sandbox,
                    "workspace": args.workspace,
                    "name": args.name,
                    "version": args.version,
                }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            let template: crate::workspace::TemplateManifest = serde_json::from_value(response)?;
            println!("built template {}@{}", template.name, template.version);
            Ok(())
        }
        TemplateCommands::List => {
            let response = send_managed(socket, "template.list", json!({}))?;
            if is_json() {
                return emit_json(response);
            }
            let templates: Vec<crate::workspace::TemplateManifest> =
                serde_json::from_value(response)?;
            if templates.is_empty() {
                println!("no templates");
            }
            for template in templates {
                println!("{}@{}", template.name, template.version);
            }
            Ok(())
        }
        TemplateCommands::Show(args) => {
            let response = send_managed(
                socket,
                "template.get",
                json!({ "name": args.name, "version": args.version }),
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
                json!({ "name": args.name, "version": args.version }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            println!("removed template {}@{}", args.name, args.version);
            Ok(())
        }
    }
}
