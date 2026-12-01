use anyhow::Result;
use clap::ArgMatches;
use serde_json::json;

use crate::cli::{Cli, ConfigCommands};
use crate::config;

use super::{emit_json, is_json};

pub(crate) fn run_config_command(
    command: &ConfigCommands,
    cli: &Cli,
    _matches: &ArgMatches,
) -> Result<()> {
    match command {
        ConfigCommands::Show(_) => {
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
