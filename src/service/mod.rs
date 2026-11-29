use std::path::PathBuf;

use anyhow::Result;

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
        ServiceCommands::PrintUnit(args) => {
            let unit = render_unit(&UnitConfig {
                binary: args.binary,
                state_dir: args.state_dir,
                socket: args.socket,
                socket_group: args.socket_group.clone(),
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
