//! The command line: parsing, config defaults, and dispatch.
//!
//! `run` is the whole entry point. It parses the arguments, applies the config
//! file to the values the operator did not type, and hands the command to the
//! module that implements it. Each command module owns one command group and
//! prints its own result, so this file stays a table of contents.
//!
//! The modules are grouped by what a command acts on:
//!
//! - `sandbox`, `workspace`, `stats`, `ps`, and `registry` are the lifecycle and
//!   inspection commands.
//! - `enclavefile` is the `up`/`down`/`restart` path driven by an Enclavefile.
//! - `rootfs`, `auth`, `policy`, and `daemon` cover the rest of the CLI surface.
//! - `internal` is the helper entry points the daemon re-executes itself into.
//! - `config_defaults`, `send`, and `confirm` are what every command group shares.

mod audit;
mod auth;
mod config;
mod config_defaults;
mod confirm;
mod daemon;
mod dev;
mod enclavefile;
mod exit;
mod inspect;
mod internal;
mod lease;
mod migrate;
mod network;
mod operation;
mod output;
mod plugin;
mod plugin_commands;
mod policy;
mod project;
mod ps;
mod registry;
mod rootfs;
mod runtime;
mod sandbox;
mod sandbox_template;
mod send;
mod service;
mod ssh;
mod stats;
mod table;
mod template;
mod tls;
mod transition;
mod workspace;

use anyhow::{bail, Result};

use clap::{CommandFactory, FromArgMatches};
pub use exit::exit_code_of;
pub(crate) use output::{assume_yes, declined, non_interactive, set_confirmation_policy};
pub use output::{emit as emit_json, emit_failure, is_json, process_exit_code, set_json};
use serde_json::json;

use crate::cli::{Cli, Commands, InternalCommands};

pub(crate) use confirm::{
    confirm_destructive_action, report_retained_resources, require_confirmation,
};
pub(crate) use send::{print_operation_id, send, send_managed};
pub(crate) use transition::print_state_transition;

pub fn run() -> Result<()> {
    let _cli_total = crate::perf::Timer::new("cli.total");
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches)?;
    set_json(cli.json);
    let non_interactive =
        cli.non_interactive || !std::io::IsTerminal::is_terminal(&std::io::stdin());
    set_confirmation_policy(non_interactive, cli.yes);
    crate::perf::set_verbose(cli.verbose);
    tls::configure(&cli)?;
    let _config_load = crate::perf::Timer::new("cli.config_load");
    let file_config = crate::config::load_config(cli.config.as_deref())?;
    config_defaults::apply_config_defaults(&mut cli, &matches, &file_config);
    let project_config_path = std::env::current_dir()
        .ok()
        .and_then(|cwd| crate::config::find_project_config(&cwd));
    let project_config = project_config_path
        .as_deref()
        .map(crate::config::load_project_config)
        .transpose()?;
    config_defaults::apply_project_defaults(
        &mut cli,
        &matches,
        project_config.as_ref(),
        &file_config,
    )?;
    daemon::configure_automatic_start_defaults(&file_config, cli.start_daemon);
    project::apply_selection(&mut cli, &matches)?;
    ensure_command_permissions(&cli.command)?;
    let _ssh_tunnel = ssh::configure(&mut cli, &matches, project_config.as_ref())?;
    match cli.command {
        Commands::Internal { command } => match *command {
            InternalCommands::WorkspaceSessionLaunch(args) => {
                internal::run_workspace_session_launch(*args)
            }
            InternalCommands::WorkspaceSessionInit(args) => {
                internal::run_workspace_session_init(*args)
            }
            InternalCommands::WorkspaceSessionBootstrap(args) => {
                internal::run_workspace_session_bootstrap(args)
            }
            InternalCommands::WorkspaceSessionLoop(args) => {
                internal::run_workspace_session_loop(args)
            }
            InternalCommands::WorkspaceSessionPersistentHelper(args) => {
                internal::run_workspace_session_persistent_helper(args)
            }
            InternalCommands::WorkspaceCommand(args) => internal::run_workspace_command(args),
            InternalCommands::WorkspaceFileReceive(args) => {
                internal::run_workspace_file_receive(args)
            }
        },
        Commands::Daemon { command } => daemon::run_daemon_command(&cli.socket, *command),
        Commands::Ping => {
            let result = send(&cli.socket, "ping", json!({}))?;
            if is_json() {
                return emit_json(result);
            }
            println!("pong");
            Ok(())
        }
        Commands::Health => {
            let result = send(&cli.socket, "daemon.health", json!({}))?;
            if is_json() {
                return emit_json(result);
            }
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        Commands::Config { ref command } => config::run_config_command(command, &cli, &matches),
        Commands::Doctor(args) if args.host => {
            let checks = crate::doctor::preflight(&crate::paths::default_state_dir(), &cli.socket);
            let ok = !crate::doctor::failed(&checks);
            if is_json() {
                emit_json(json!({ "ok": ok, "checks": checks }))?;
                if !ok {
                    std::process::exit(1);
                }
                return Ok(());
            }
            for check in &checks {
                println!(
                    "{:<20} {:<5} {}",
                    check.check,
                    check.status.to_uppercase(),
                    check.message
                );
                if let Some(remediation) = &check.remediation {
                    println!("{:<26} {}", "", remediation);
                }
            }
            if !ok {
                anyhow::bail!("host preflight failed");
            }
            Ok(())
        }
        Commands::Doctor(args) => {
            let action = if args.repair {
                "daemon.doctor.repair"
            } else {
                "daemon.doctor"
            };
            let result = if args.repair {
                send_managed(&cli.socket, action, json!({}))?
            } else {
                send(&cli.socket, action, json!({}))?
            };
            if is_json() {
                return emit_json(result);
            }
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        Commands::Init => enclavefile::run_init(),
        Commands::Up(args) => enclavefile::run_up(&cli.socket, args),
        Commands::Dev(args) => dev::run_dev(&cli.socket, args),
        Commands::Down => enclavefile::run_down(&cli.socket),
        Commands::Validate(args) => enclavefile::run_validate(args),
        Commands::Restart(args) => enclavefile::run_restart(&cli.socket, args),
        Commands::Create(args) => sandbox::run_create(&cli.socket, args),
        Commands::Start { sandbox } => sandbox::run_start(&cli.socket, &sandbox),
        Commands::Stop { sandbox } => sandbox::run_stop(&cli.socket, &sandbox),
        Commands::Pause { sandbox } => sandbox::run_pause(&cli.socket, &sandbox),
        Commands::Resume { sandbox } => sandbox::run_resume(&cli.socket, &sandbox),
        Commands::Destroy(args) => sandbox::run_destroy(&cli.socket, args),
        Commands::List => sandbox::run_list(&cli.socket),
        Commands::Stats => stats::run_stats(&cli.socket),
        Commands::Ps(args) => ps::run_ps(&cli.socket, args),
        Commands::Status { sandbox } => sandbox::run_status(&cli.socket, &sandbox),
        Commands::Services { sandbox } => sandbox::run_services(&cli.socket, &sandbox),
        Commands::Remove { sandbox_id } => sandbox::run_remove(&cli.socket, &sandbox_id),
        Commands::Resize(args) => sandbox::run_resize(&cli.socket, args),
        Commands::Wipe(args) => sandbox::run_wipe(&cli.socket, args),
        Commands::Workspace { command } => workspace::run_workspace_command(&cli.socket, command),
        Commands::Snapshot { command } => workspace::run_snapshot_command(&cli.socket, command),
        Commands::Registry { command } => registry::run_registry_command(&cli.socket, command),
        Commands::Rootfs { command } => rootfs::run_rootfs_command(command),
        Commands::Auth { command } => auth::run_auth_command(command),
        Commands::Policy { command } => policy::run_policy_command(&cli.socket, command),
        Commands::Runtime { command } => runtime::run_runtime_command(command),
        Commands::Service { command } => service::run_service_command(command),
        Commands::Audit { command } => audit::run_audit_command(&cli.socket, command),
        Commands::Operation { command } => operation::run_operation_command(&cli.socket, command),
        Commands::Lease { command } => lease::run_lease_command(&cli.socket, command),
        Commands::Migrate { command } => migrate::run_migrate_command(&cli.socket, command),
        Commands::Network { command } => network::run_network_command(&cli.socket, command),
        Commands::Logs(args) => inspect::run_operation_logs(&cli.socket, &args.operation),
        Commands::Inspect(args) => inspect::run_inspect(&cli.socket, args.no_redact),
        Commands::Trace(args) => inspect::run_trace(&cli.socket, &args.operation_id),
        Commands::BugReport(args) => inspect::run_bug_report(&cli.socket, args.output),
        Commands::Completions(args) => inspect::run_completions(args.shell),
        Commands::Template { command } => template::run_template_command(&cli.socket, command),
        Commands::SandboxTemplate { command } => {
            sandbox_template::run_sandbox_template_command(&cli.socket, command)
        }
        Commands::Plugin { command } => plugin::run_plugin_command(&cli.socket, command),
        Commands::Project { command } => project::run_project_command(&cli.socket, command),
        Commands::External(args) => {
            plugin_commands::run_external(&cli.socket, cli.project.as_deref(), &args)
        }
    }
}

/// Refuse the local commands that must run as root.
///
/// Daemon client commands are allowed for non-root callers when the socket is
/// group-accessible and the daemon policy grants the action. Local token, rootfs,
/// service, and daemon process management still require root.
fn ensure_command_permissions(command: &Commands) -> Result<()> {
    let root_required = match command {
        Commands::Internal { .. }
        | Commands::Auth { .. }
        | Commands::Rootfs { .. }
        | Commands::Service { .. } => true,
        Commands::Project { command } => matches!(
            command,
            crate::cli::ProjectCommands::Create(_)
                | crate::cli::ProjectCommands::Start(_)
                | crate::cli::ProjectCommands::Shutdown(_)
                | crate::cli::ProjectCommands::Destroy(_)
        ),
        Commands::Daemon { command } => {
            !matches!(command.as_ref(), crate::cli::DaemonCommands::Status)
        }
        _ => false,
    };
    if root_required && unsafe { libc::geteuid() } != 0 {
        bail!("this command requires root privileges. Re-run with sudo.");
    }
    Ok(())
}
