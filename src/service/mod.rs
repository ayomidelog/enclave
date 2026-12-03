use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::cli::{ServiceCommands, ServiceInstallArgs};

mod systemd;
mod unit;

pub(crate) use unit::{render_unit, UnitConfig};

pub(crate) fn run(command: ServiceCommands) -> Result<()> {
    match command {
        ServiceCommands::Install(args) => install(args),
        ServiceCommands::Uninstall => {
            systemd::uninstall()?;
            if crate::commands::is_json() {
                return crate::commands::emit_json(serde_json::json!({ "removed": true }));
            }
            println!("removed enclave.service");
            Ok(())
        }
        ServiceCommands::Start => control("start", "started"),
        ServiceCommands::Stop => control("stop", "stopped"),
        ServiceCommands::Restart => control("restart", "restarted"),
        ServiceCommands::Status => status(),
        ServiceCommands::Logs(args) => systemd::logs(args.lines, args.follow),
        ServiceCommands::SetupAccess(args) => setup_access(&args),
        ServiceCommands::PrintUnit(args) => {
            let unit = render_unit(&UnitConfig {
                binary: args.binary,
                state_dir: args.state_dir,
                socket: args.socket,
                socket_group: args.socket_group.clone(),
                stop_timeout_secs: args
                    .stop_timeout_secs
                    .unwrap_or_else(systemd::default_stop_timeout_secs),
            });
            print!("{unit}");
            Ok(())
        }
    }
}

fn install(args: ServiceInstallArgs) -> Result<()> {
    let binary = args.binary.unwrap_or_else(|| {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/enclave"))
    });
    let path = systemd::install(&systemd::InstallOptions {
        binary,
        state_dir: args.state_dir,
        socket: args.socket,
        enable: !args.no_enable,
        start: !args.no_start,
        socket_group: args.socket_group,
        socket_activation: args.socket_activation,
        stop_timeout_secs: args.stop_timeout_secs,
    })?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({ "unit": path }));
    }
    println!("installed {}", path.display());
    Ok(())
}

fn control(action: &str, verb: &str) -> Result<()> {
    let output = systemd::control(action)?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "action": action,
            "output": output,
        }));
    }
    if action == "status" {
        print!("{output}");
    } else {
        println!("enclave.service {verb}");
    }
    Ok(())
}

fn status() -> Result<()> {
    control("status", "status")
}

#[cfg(test)]
#[path = "../../tests/src/service.rs"]
mod tests;

fn setup_access(args: &crate::cli::ServiceAccessArgs) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("service setup-access must run as root");
    }
    let user = args
        .user
        .clone()
        .or_else(|| std::env::var("SUDO_USER").ok())
        .ok_or_else(|| anyhow::anyhow!("pass --user or run through sudo"))?;
    if user == "root" {
        anyhow::bail!("root already has access; pass a non-root user");
    }
    run_host("groupadd", &["-f", &args.group])?;
    run_host("usermod", &["-aG", &args.group, &user])?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "group": args.group,
            "user": user,
            "relogin_required": true,
        }));
    }
    println!(
        "added {user} to group {}; log out and back in, then run `enclave doctor --host`",
        args.group
    );
    Ok(())
}

fn run_host(program: &str, args: &[&str]) -> Result<()> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to run {program}"))?;
    if !output.status.success() {
        anyhow::bail!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}
