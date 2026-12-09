use anyhow::Result;
use clap::ArgMatches;
use serde_json::json;

use crate::cli::{Cli, ConfigCommands};
use crate::config;

use super::{emit_json, is_json};

pub(crate) fn run_config_command(
    command: &ConfigCommands,
    cli: &Cli,
    matches: &ArgMatches,
) -> Result<()> {
    match command {
        ConfigCommands::Show(args) => {
            if args.effective {
                return show_effective(cli, matches);
            }
            let user_config = config::resolve_config_path(cli.config.as_deref());
            let project_config = std::env::current_dir()
                .ok()
                .and_then(|cwd| config::find_project_config(&cwd));
            let value = json!({
                "user_config": user_config,
                "project_config": project_config,
                "socket": cli.socket,
                "project": cli.project,
                "start_daemon": cli.start_daemon,
            });
            if is_json() {
                return emit_json(value);
            }
            println!(
                "user config:    {}",
                user_config
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "none".to_string())
            );
            println!(
                "project config: {}",
                project_config
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_else(|| "none".to_string())
            );
            println!("socket:         {}", cli.socket.display());
            println!(
                "project:        {}",
                cli.project.as_deref().unwrap_or("default")
            );
            println!("start daemon:   {}", cli.start_daemon);
            Ok(())
        }
    }
}

fn show_effective(cli: &Cli, matches: &ArgMatches) -> Result<()> {
    use clap::parser::ValueSource;
    let project_config_path = std::env::current_dir()
        .ok()
        .and_then(|cwd| config::find_project_config(&cwd));
    let project_config = project_config_path
        .as_deref()
        .map(config::load_project_config)
        .transpose()?;
    let file_config = config::load_config(cli.config.as_deref())?;
    let socket_flag = (matches.value_source("socket") != Some(ValueSource::DefaultValue))
        .then(|| cli.socket.clone());
    let start_daemon_flag = matches.value_source("start_daemon") == Some(ValueSource::CommandLine);
    let resolved = config::resolve_connection(
        socket_flag,
        start_daemon_flag,
        project_config.as_ref(),
        file_config.socket.as_ref(),
    )?;
    let value = json!({
        "socket": {"value": resolved.socket, "source": resolved.socket_source},
        "autostart": {"value": resolved.autostart, "source": resolved.autostart_source},
        "project": {"value": resolved.project, "source": resolved.project_source},
        "mode": resolved.mode,
        "runtime": resolved.runtime,
        "default_sandbox": resolved.default_sandbox,
        "default_template": resolved.default_template,
        "project_config": project_config_path,
    });
    if is_json() {
        return emit_json(value);
    }
    println!(
        "socket:           {} ({})",
        resolved.socket.display(),
        resolved.socket_source
    );
    println!(
        "autostart:        {} ({})",
        resolved.autostart, resolved.autostart_source
    );
    println!(
        "project:          {} ({})",
        resolved.project.as_deref().unwrap_or("default"),
        resolved.project_source.unwrap_or("default")
    );
    println!(
        "project config:   {}",
        project_config_path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    if let Some(mode) = resolved.mode.as_deref() {
        println!("mode:             {mode} (enclave.toml connection.mode)");
    }
    if let Some(runtime) = resolved.runtime.as_deref() {
        println!("runtime:          {runtime} (enclave.toml connection.runtime)");
    }
    if let Some(sandbox) = resolved.default_sandbox.as_deref() {
        println!("default sandbox:  {sandbox} (enclave.toml defaults)");
    }
    if let Some(template) = resolved.default_template.as_deref() {
        println!("default template: {template} (enclave.toml defaults)");
    }
    Ok(())
}
