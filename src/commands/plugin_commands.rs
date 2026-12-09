//! Commands contributed by plugins: `enclave <name> [args...]`.
//!
//! Anything the built-in parser does not recognize is offered to enabled
//! plugins. The executable path is resolved by the daemon from the verified
//! manifest, so the CLI never guesses the daemon's state directory; the
//! command itself runs CLI-side, as the caller, with the daemon socket and
//! project passed through the environment.

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};

use super::exit::{CliExit, EXIT_INVALID_INPUT};
use super::send_managed;

/// Run an external subcommand against the daemon at `socket`.
pub(crate) fn run_external(socket: &Path, project: Option<&str>, args: &[String]) -> Result<()> {
    let Some(name) = args.first() else {
        return Err(CliExit::error(
            EXIT_INVALID_INPUT,
            "missing plugin command; see `enclave plugin commands`",
        ));
    };
    let response = send_managed(socket, "plugin.list", serde_json::json!({}))?;
    let plugins: Vec<crate::plugin::PluginView> =
        serde_json::from_value(response).context("failed to read the daemon plugin list")?;
    let Some((plugin, command)) = find_command(&plugins, name) else {
        return Err(CliExit::error(
            EXIT_INVALID_INPUT,
            format!("unknown command '{name}'; see `enclave plugin commands`"),
        ));
    };
    if !plugin.enabled {
        return Err(CliExit::error(
            EXIT_INVALID_INPUT,
            format!(
                "command '{name}' belongs to disabled plugin '{}'",
                plugin.name
            ),
        ));
    }
    let status = run_executable(
        Path::new(&command.run),
        &args[1..],
        socket,
        project.unwrap_or("default"),
    )?;
    match status.code() {
        Some(0) => Ok(()),
        // The child's status propagates exactly, the way git and cargo treat
        // external subcommands; the child owns its output already, so nothing
        // is printed here. This must exit directly: the shared error path
        // funnels every failure to a generic status.
        Some(code) => std::process::exit(code),
        None => {
            tracing::error!("plugin command '{name}' was killed");
            std::process::exit(128 + status.signal().unwrap_or(0));
        }
    }
}

/// The first plugin declaring `name`, in daemon list order. The caller decides
/// what a disabled plugin means, so the error can name it.
pub(crate) fn find_command<'a>(
    plugins: &'a [crate::plugin::PluginView],
    name: &str,
) -> Option<(
    &'a crate::plugin::PluginView,
    &'a crate::plugin::PluginCommandView,
)> {
    plugins.iter().find_map(|plugin| {
        plugin
            .commands
            .iter()
            .find(|command| command.name == name)
            .map(|command| (plugin, command))
    })
}

fn run_executable(
    run: &Path,
    args: &[String],
    socket: &Path,
    project: &str,
) -> Result<std::process::ExitStatus> {
    Command::new(run)
        .args(args)
        .env("ENCLAVE_SOCKET", socket)
        .env("ENCLAVE_PROJECT", project)
        .status()
        .with_context(|| format!("failed to run plugin command {}", run.display()))
}

#[cfg(test)]
#[path = "../../tests/src/commands/plugin_commands.rs"]
mod tests;
