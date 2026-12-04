//! Client-side SSH tunnel setup.
//!
//! When the operator names an SSH destination, the tunnel is established up
//! front and the command runs against the forwarded socket as if it were
//! local. Resolution is explicit flag, then environment, then the
//! `enclave.toml` connection mode, and an explicit choice always beats an
//! ambient one: an explicit `--socket` or `--tls-address` wins over an SSH
//! mode from the project file, while two explicit remotes are refused
//! rather than guessed between.
//!
//! Commands that never dial the daemon ignore an ambient SSH mode and
//! refuse an explicit one, because a flag that cannot work should fail
//! loudly instead of vanishing.

use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::{parser::ValueSource, ArgMatches};

use enclave_client::ssh::{parse_ssh_url, split_host_port, SshOptions, SshTunnel};

use crate::cli::{Cli, Commands, DaemonCommands};
use crate::config::ProjectConfig;

/// Establish the SSH tunnel the invocation asked for, if any.
///
/// On success the CLI socket points at the forwarded path and the
/// returned guard owns the `ssh` child for the rest of the command.
pub(crate) fn configure(
    cli: &mut Cli,
    matches: &ArgMatches,
    project_config: Option<&ProjectConfig>,
) -> Result<Option<SshTunnel>> {
    let connection = project_config.and_then(|config| config.connection.as_ref());
    let explicit = cli
        .ssh
        .as_deref()
        .map(str::trim)
        .filter(|destination| !destination.is_empty())
        .map(|destination| (destination.to_string(), SshSource::Flag))
        .or_else(|| {
            std::env::var("ENCLAVE_SSH")
                .ok()
                .map(|destination| destination.trim().to_string())
                .filter(|destination| !destination.is_empty())
                .map(|destination| (destination, SshSource::Env))
        });
    let ambient = connection
        .and_then(|connection| connection.mode.as_deref())
        .map(str::trim)
        .filter(|mode| mode.starts_with("ssh://"))
        .map(|mode| (mode.to_string(), SshSource::Mode));
    let Some((requested, source)) = explicit.or(ambient) else {
        return Ok(None);
    };
    let tls_active = cli.tls_address.is_some()
        || std::env::var("ENCLAVE_TLS_ADDRESS")
            .map(|address| !address.trim().is_empty())
            .unwrap_or(false);
    if tls_active {
        if source == SshSource::Mode {
            return Ok(None);
        }
        bail!("--ssh and --tls-address both name a remote; use one");
    }
    let socket_flag = matches.value_source("socket") == Some(ValueSource::CommandLine);
    if socket_flag {
        if source == SshSource::Mode {
            return Ok(None);
        }
        bail!("--socket names a local socket and --ssh forwards a remote one; use one");
    }
    if is_local_only(&cli.command) {
        if source == SshSource::Mode {
            return Ok(None);
        }
        bail!("--ssh connects to a remote daemon, which this command never uses");
    }

    let (destination, port) = match source {
        SshSource::Mode => {
            let url = parse_ssh_url(&requested)?;
            (url.destination, url.port)
        }
        _ => {
            let (destination, port) = split_host_port(&requested);
            (destination, port)
        }
    };
    let remote_socket = cli
        .ssh_socket
        .clone()
        .or_else(|| std::env::var_os("ENCLAVE_SSH_SOCKET").map(PathBuf::from))
        .or_else(|| connection.and_then(|connection| connection.ssh_socket.clone()))
        .or_else(|| {
            (source == SshSource::Mode)
                .then(|| parse_ssh_url(&requested).ok())
                .flatten()
                .and_then(|url| url.remote_socket)
        })
        .unwrap_or_else(crate::paths::default_socket_path);
    let identity_file = cli
        .ssh_identity
        .clone()
        .or_else(|| std::env::var_os("ENCLAVE_SSH_IDENTITY").map(PathBuf::from))
        .or_else(|| connection.and_then(|connection| connection.ssh_identity.clone()));
    let mut raw = cli.ssh_opt.clone();
    if let Some(more) = connection.and_then(|connection| connection.ssh_options.clone()) {
        raw.extend(more);
    }
    let mut ssh_options = Vec::new();
    for opt in &raw {
        let Some((key, value)) = opt.split_once('=') else {
            bail!("--ssh-opt must be KEY=VALUE, got '{opt}'");
        };
        if key.trim().is_empty() {
            bail!("--ssh-opt must be KEY=VALUE, got '{opt}'");
        }
        ssh_options.push((key.trim().to_string(), value.to_string()));
    }
    let tunnel = SshTunnel::establish(&SshOptions {
        destination: destination.clone(),
        port,
        remote_socket: remote_socket.clone(),
        identity_file: identity_file.clone(),
        ssh_options,
        connect_timeout: None,
        ssh_binary: None,
    })?;
    let advertised = match port {
        Some(port) => format!("{destination}:{port}"),
        None => destination,
    };
    std::env::set_var("ENCLAVE_SSH", advertised);
    std::env::set_var("ENCLAVE_SSH_SOCKET", &remote_socket);
    if let Some(identity) = identity_file {
        std::env::set_var("ENCLAVE_SSH_IDENTITY", &identity);
    }
    cli.socket = tunnel.path().to_path_buf();
    Ok(Some(tunnel))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SshSource {
    Flag,
    Env,
    Mode,
}

/// Commands that act on local files, local processes, or no daemon at all.
fn is_local_only(command: &Commands) -> bool {
    match command {
        Commands::Internal { .. }
        | Commands::Config { .. }
        | Commands::Auth { .. }
        | Commands::Runtime { .. }
        | Commands::Service { .. }
        | Commands::Rootfs { .. }
        | Commands::Init
        | Commands::Validate(_)
        | Commands::Completions(_) => true,
        Commands::Doctor(args) => args.host,
        Commands::Daemon { command } => matches!(
            command.as_ref(),
            DaemonCommands::Run(_) | DaemonCommands::Start(_)
        ),
        _ => false,
    }
}

#[cfg(test)]
#[path = "../../tests/src/commands/ssh.rs"]
mod tests;
