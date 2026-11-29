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
            crate::project::shutdown(&project)?;
            if is_json() {
                return emit_json(serde_json::json!({ "name": project.name, "state": "stopped" }));
            }
            println!("project {} daemon stopped", project.name);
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
