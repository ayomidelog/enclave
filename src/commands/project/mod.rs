//! Dedicated project daemons and projects that share one daemon.

mod dedicated;
mod shared;

use anyhow::Result;

use crate::cli::ProjectCommands;

pub(crate) fn run_project_command(
    socket: &std::path::Path,
    command: ProjectCommands,
) -> Result<()> {
    match command {
        ProjectCommands::Shared(command) => shared::run(socket, command),
        command => dedicated::run(command),
    }
}

pub(crate) fn apply_selection(cli: &mut crate::cli::Cli, matches: &clap::ArgMatches) -> Result<()> {
    let Some(name) = cli.project.clone() else {
        return Ok(());
    };
    if let Ok(project) = crate::project::get(&name) {
        std::env::remove_var("ENCLAVE_PROJECT");
        if socket_is_default(matches) {
            cli.socket = project.socket_path.clone();
        }
        if let crate::cli::Commands::Daemon { command } = &mut cli.command {
            match command.as_mut() {
                crate::cli::DaemonCommands::Run(args) => {
                    let nested = matches
                        .subcommand_matches("daemon")
                        .and_then(|matches| matches.subcommand_matches("run"));
                    if arg_is_default(nested, "state_dir") {
                        args.launch.state_dir = project.state_dir.clone();
                    }
                    if arg_is_default(nested, "pid_file") {
                        args.launch.pid_file = project.pid_file.clone();
                    }
                }
                crate::cli::DaemonCommands::Start(args) => {
                    let nested = matches
                        .subcommand_matches("daemon")
                        .and_then(|matches| matches.subcommand_matches("start"));
                    if arg_is_default(nested, "state_dir") {
                        args.launch.state_dir = project.state_dir.clone();
                    }
                    if arg_is_default(nested, "pid_file") {
                        args.launch.pid_file = project.pid_file.clone();
                    }
                }
                _ => {}
            }
        }
        return Ok(());
    }
    std::env::set_var("ENCLAVE_PROJECT", name);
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
