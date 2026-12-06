//! The daemon command group.
//!
//! `daemon run` is the foreground daemon process itself. The other commands
//! manage it from outside: `start` spawns a background daemon and waits for it
//! to answer, `stop` asks a running one to shut down, and `status` reports what
//! it is doing.
//!
//! The commands that change host state need a daemon, and starting one is a
//! decision the operator opts into. That policy, and the machinery for spawning
//! the background process, live in their own modules:
//!
//! - `start` spawns the daemon, prepares its directories, and rotates its log.
//! - `autostart` decides whether a command may start a daemon by itself.

mod autostart;
mod start;

use std::path::Path;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::cli::DaemonCommands;
use crate::daemon::{run_daemon, DaemonConfig};
use crate::sandbox::SandboxListItem;
use crate::workspace::WorkspaceMetadata;

use super::send;

pub(crate) use autostart::{
    configure_automatic_start_defaults, ensure_daemon_running, ensure_daemon_running_for_action,
};

pub(crate) fn run_daemon_command(socket: &Path, command: DaemonCommands) -> Result<()> {
    match command {
        DaemonCommands::Run(args) => {
            // A second daemon on the same socket would fight the first over the
            // state lock, so refuse before doing any work.
            if send(socket, "ping", json!({})).is_ok() {
                bail!(
                    "daemon already running on {}. Stop it first with `enclave daemon stop`.",
                    socket.display()
                );
            }
            run_daemon(DaemonConfig {
                socket_path: socket.to_path_buf(),
                state_dir: args.launch.state_dir,
                pid_file: args.launch.pid_file,
                debootstrap_binary: args.launch.debootstrap_binary,
                workspace_apparmor_profile: args.launch.workspace_apparmor_profile,
                workspace_selinux_label: args.launch.workspace_selinux_label,
                idle_stop_after_secs: args.launch.idle_stop_after_secs,
                destroy_after_secs: args.launch.destroy_after_secs,
                default_workspace_cpu_percent: args.launch.default_workspace_cpu_percent,
                default_workspace_max_processes: args.launch.default_workspace_max_processes,
                task_count_threshold: args.launch.task_count_threshold,
                detached_process_threshold: args.launch.detached_process_threshold,
                max_running_workspaces: args.launch.max_running_workspaces,
                sweep_interval_secs: args.launch.sweep_interval_secs,
                sweep_enabled: args.launch.sweep_enabled,
                evict_idle: args.launch.evict_idle,
                ephemeral: args.launch.ephemeral,
                socket_group: args.launch.socket_group,
                metrics_enabled: args.launch.metrics_enabled,
                audit_max_bytes: args.launch.audit_max_bytes,
                audit_retain_files: args.launch.audit_retain_files,
                snapshot_high_water_percent: args.launch.snapshot_high_water_percent.min(100),
                allow_host_local: args.launch.allow_host_local,
                tls: tls_config(&args.launch.tls)?,
            })
        }
        DaemonCommands::Start(args) => start::start_daemon(socket, args),
        DaemonCommands::Stop => {
            let outcome = match send(socket, "shutdown", json!({})) {
                Ok(_) => json!({ "state": "stopping" }),
                Err(err) if crate::client::is_daemon_unreachable(&err) => {
                    json!({ "state": "not_running" })
                }
                Err(err) => return Err(err),
            };
            if crate::commands::is_json() {
                return crate::commands::emit_json(outcome);
            }
            if outcome["state"] == "stopping" {
                println!("daemon stop signal sent");
            } else {
                println!("daemon is not running");
            }
            Ok(())
        }
        DaemonCommands::Drain(args) => {
            let client = enclave_client::Client::new(socket.to_path_buf());
            let response = client.post(
                "/v1/daemon/drain",
                Some(&json!({
                    "timeout_ms": args.timeout_ms.clamp(1, 300_000),
                    "cancel": args.cancel,
                })),
            )?;
            if crate::commands::is_json() {
                return crate::commands::emit_json(response);
            }
            println!(
                "daemon draining; {} operation(s) still running",
                response["remaining"].as_array().map(Vec::len).unwrap_or(0)
            );
            Ok(())
        }
        DaemonCommands::Status => {
            let health = send(socket, "daemon.health", json!({}))
                .with_context(|| format!("daemon is not running on {}", socket.display()))?;
            let sandboxes_value = send(socket, "sandbox.list", json!({}))?;
            let workspaces_value = send(socket, "workspace.list", json!({}))?;
            if crate::commands::is_json() {
                return crate::commands::emit_json(json!({
                    "socket": socket,
                    "health": health,
                    "sandboxes": sandboxes_value,
                    "workspaces": workspaces_value,
                }));
            }
            let sandboxes: Vec<SandboxListItem> = serde_json::from_value(sandboxes_value)?;
            let workspaces: Vec<WorkspaceMetadata> = serde_json::from_value(workspaces_value)?;
            println!(
                "daemon running on {} ({} sandboxes, {} workspaces)",
                socket.display(),
                sandboxes.len(),
                workspaces.len()
            );
            report_daemon_activity(&health);
            report_deadline_overrides(&health);
            Ok(())
        }
    }
}

/// Print the deadlines an operator has overridden.
///
/// A wait that ends sooner or later than the documented default is otherwise
/// invisible: the operator sees the consequence (a start that failed, a stop that
/// took longer) without the cause. Only the overrides are printed, because the
/// defaults are the documented behaviour and printing every one of them on each
/// status call would bury the one that changed.
fn tls_config(args: &crate::cli::TlsServerArgs) -> Result<Option<crate::daemon::tls::TlsConfig>> {
    let Some(bind) = args.tls_bind.clone() else {
        return Ok(None);
    };
    let Some(cert) = args.tls_cert.clone() else {
        bail!("--tls-cert is required with --tls-bind");
    };
    let Some(key) = args.tls_key.clone() else {
        bail!("--tls-key is required with --tls-bind");
    };
    let client_ca = args.tls_client_ca.clone();
    let mut principals = std::collections::BTreeMap::new();
    for entry in &args.tls_principal {
        let (name, uid) = entry
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--tls-principal must be CN=UID"))?;
        if name.trim().is_empty() {
            bail!("--tls-principal must name a non-empty common name");
        }
        let uid = uid
            .parse::<u32>()
            .with_context(|| format!("invalid UID in --tls-principal '{entry}'"))?;
        if principals.insert(name.trim().to_string(), uid).is_some() {
            bail!("duplicate TLS principal for common name '{}'", name.trim());
        }
    }
    Ok(Some(crate::daemon::tls::TlsConfig {
        bind,
        cert,
        key,
        client_ca,
        principals,
    }))
}

fn report_deadline_overrides(health: &Value) {
    let Some(deadlines) = health.get("deadlines").and_then(Value::as_array) else {
        return;
    };
    let overridden = deadlines
        .iter()
        .filter(|deadline| deadline.get("overridden") == Some(&Value::Bool(true)))
        .collect::<Vec<_>>();
    if overridden.is_empty() {
        return;
    }
    for deadline in overridden {
        let field = |name: &str| deadline.get(name).and_then(Value::as_str).unwrap_or("-");
        let value = deadline
            .get("value_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let default = deadline
            .get("default_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        println!(
            "deadline: {} is {value}ms (default {default}ms), set by {}",
            field("name"),
            field("variable"),
        );
    }
}

/// Say what the daemon is doing now and what it last did.
///
/// The operation ids are what tie a status report to the journal record, the log
/// lines, and the phase timings for the same operation, so they are the two
/// things worth printing beyond the counts.
fn report_daemon_activity(health: &Value) {
    if let Some(active) = health.get("active_operations").and_then(Value::as_array) {
        for operation in active {
            let field = |name: &str| operation.get(name).and_then(Value::as_str).unwrap_or("-");
            println!(
                "running: {} on {} for {}s (operation {})",
                field("action"),
                field("target"),
                operation
                    .get("elapsed_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                field("operation_id"),
            );
        }
    }

    let Some(last) = health
        .get("last_operation")
        .filter(|value| !value.is_null())
    else {
        return;
    };
    let field = |name: &str| last.get(name).and_then(Value::as_str).unwrap_or("-");
    println!(
        "last: {} {} on {} ({}, updated {})",
        field("kind"),
        field("status"),
        field("target"),
        field("phase"),
        field("updated_at"),
    );
    if let Some(error) = last.get("error").and_then(Value::as_str) {
        println!("  error: {error}");
    }
}
