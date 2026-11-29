use anyhow::Result;

use crate::cli::ProjectCommands;

use super::{emit_json, is_json};

pub(crate) fn run_project_command(command: ProjectCommands) -> Result<()> {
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
    }
}

pub(crate) fn apply_selection(cli: &mut crate::cli::Cli, matches: &clap::ArgMatches) -> Result<()> {
    let Some(name) = cli.project.clone() else {
        return Ok(());
    };
    let project = crate::project::get(&name)?;
    if socket_is_default(matches) {
        cli.socket = project.socket_path.clone();
    }
    if let crate::cli::Commands::Daemon { command } = &mut cli.command {
        match command {
            crate::cli::DaemonCommands::Run(args) => {
                let nested = matches
                    .subcommand_matches("daemon")
                    .and_then(|matches| matches.subcommand_matches("run"));
                if arg_is_default(nested, "state_dir") {
                    args.state_dir = project.state_dir.clone();
                }
                if arg_is_default(nested, "pid_file") {
                    args.pid_file = project.pid_file.clone();
                }
            }
            crate::cli::DaemonCommands::Start(args) => {
                let nested = matches
                    .subcommand_matches("daemon")
                    .and_then(|matches| matches.subcommand_matches("start"));
                if arg_is_default(nested, "state_dir") {
                    args.state_dir = project.state_dir.clone();
                }
                if arg_is_default(nested, "pid_file") {
                    args.pid_file = project.pid_file.clone();
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn socket_is_default(matches: &clap::ArgMatches) -> bool {
    use clap::parser::ValueSource;
    matches
        .value_source("socket")
        .is_none_or(|source| source == ValueSource::DefaultValue)
}

fn arg_is_default(matches: Option<&clap::ArgMatches>, name: &str) -> bool {
    use clap::parser::ValueSource;
    matches
        .map(|matches| {
            matches
                .value_source(name)
                .is_none_or(|source| source == ValueSource::DefaultValue)
        })
        .unwrap_or(true)
}
