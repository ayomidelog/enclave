use std::path::Path;

use anyhow::{Context, Result};

use crate::cli::{PluginCommands, PluginKeyCommands};

use super::{emit_json, is_json, send_managed};

pub(crate) fn run_plugin_command(socket: &Path, command: PluginCommands) -> Result<()> {
    match command {
        PluginCommands::List => {
            let response = send_managed(socket, "plugin.list", serde_json::json!({}))?;
            if is_json() {
                return emit_json(response);
            }
            let plugins: Vec<crate::plugin::PluginView> = serde_json::from_value(response)?;
            if plugins.is_empty() {
                println!("no plugins");
            }
            for plugin in plugins {
                print_plugin(&plugin);
            }
            Ok(())
        }
        PluginCommands::Install(args) => {
            let source = if args.source.to_ascii_lowercase().starts_with("http://")
                || args.source.to_ascii_lowercase().starts_with("https://")
            {
                args.source
            } else {
                std::path::Path::new(&args.source)
                    .canonicalize()
                    .with_context(|| format!("failed to resolve {}", args.source))?
                    .to_string_lossy()
                    .to_string()
            };
            let response = send_managed(
                socket,
                "plugin.install",
                serde_json::json!({ "source": source }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            let plugin: crate::plugin::PluginView = serde_json::from_value(response)?;
            println!(
                "installed {} {} [{}]",
                plugin.name, plugin.version, plugin.path
            );
            Ok(())
        }
        PluginCommands::Enable(args) => set_enabled(socket, &args.name, true),
        PluginCommands::Disable(args) => set_enabled(socket, &args.name, false),
        PluginCommands::Logs(args) => {
            let response = send_managed(
                socket,
                "plugin.logs",
                serde_json::json!({ "name": args.name, "tail": args.tail }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            let lines = response
                .get("lines")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            if lines.is_empty() {
                println!("no plugin logs");
            }
            for line in lines {
                if let Some(line) = line.as_str() {
                    println!("{line}");
                }
            }
            Ok(())
        }
        PluginCommands::Permissions(args) => {
            let response = send_managed(
                socket,
                "plugin.permissions",
                serde_json::json!({ "name": args.name }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            let plugin: crate::plugin::PluginView = serde_json::from_value(response)?;
            print_plugin(&plugin);
            println!("  path: {}", plugin.path);
            println!(
                "  providers: {:?}  stores: {:?}  secrets: {:?}  network: {}  read paths: {:?}  write paths: {:?}",
                plugin.providers,
                plugin.stores,
                plugin.permissions.secrets_read,
                plugin.permissions.network,
                plugin.permissions.filesystem_read,
                plugin.permissions.filesystem_write
            );
            Ok(())
        }
        PluginCommands::Config(args) => {
            if let Some(file) = &args.file {
                let raw = std::fs::read_to_string(file)
                    .with_context(|| format!("failed to read {}", file.display()))?;
                let value: serde_json::Value = serde_json::from_str(&raw)
                    .with_context(|| format!("invalid JSON in {}", file.display()))?;
                let response = send_managed(
                    socket,
                    "plugin.config.set",
                    serde_json::json!({ "name": args.name, "config": value }),
                )?;
                if is_json() {
                    return emit_json(response);
                }
                println!("configured plugin {}", args.name);
                Ok(())
            } else {
                let response = send_managed(
                    socket,
                    "plugin.config.get",
                    serde_json::json!({ "name": args.name }),
                )?;
                if is_json() {
                    return emit_json(response);
                }
                println!("{}", serde_json::to_string_pretty(&response["config"])?);
                Ok(())
            }
        }
        PluginCommands::Key { command } => match command {
            PluginKeyCommands::List => {
                let response = send_managed(socket, "plugin.key.list", serde_json::json!({}))?;
                if is_json() {
                    return emit_json(response);
                }
                let keys: Vec<crate::plugin::TrustKey> = serde_json::from_value(response)?;
                if keys.is_empty() {
                    println!("no plugin keys");
                }
                for key in keys {
                    println!(
                        "{} {} [{}] {}",
                        key.name,
                        key.fingerprint,
                        if key.system { "system" } else { "state" },
                        key.path.display()
                    );
                }
                Ok(())
            }
            PluginKeyCommands::Remove(args) => {
                let response = send_managed(
                    socket,
                    "plugin.key.remove",
                    serde_json::json!({ "name": args.name }),
                )?;
                if is_json() {
                    return emit_json(response);
                }
                if response["removed"].as_bool().unwrap_or(false) {
                    println!("removed {}", args.name);
                } else {
                    println!("plugin key {} not found", args.name);
                }
                Ok(())
            }
        },
        PluginCommands::Validate(args) => {
            let plugin = crate::plugin::validate_path(&args.path)?;
            if is_json() {
                return emit_json(serde_json::to_value(plugin)?);
            }
            println!("{} is valid", plugin.name);
            Ok(())
        }
        PluginCommands::Digest(args) => {
            let root = if args.path.is_dir() {
                args.path
            } else {
                args.path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| Path::new(".").to_path_buf())
            };
            let digest = crate::plugin::artifact_digest_hex(&root)?;
            if is_json() {
                return emit_json(serde_json::json!({
                    "path": root,
                    "sha256": digest,
                }));
            }
            println!("{digest}");
            Ok(())
        }
        PluginCommands::Commands => {
            let response = send_managed(socket, "plugin.list", serde_json::json!({}))?;
            let plugins: Vec<crate::plugin::PluginView> = serde_json::from_value(response)?;
            let commands: Vec<serde_json::Value> = plugins
                .iter()
                .filter(|plugin| plugin.enabled)
                .flat_map(|plugin| {
                    plugin.commands.iter().map(|command| {
                        serde_json::json!({
                            "name": command.name,
                            "plugin": plugin.name,
                            "description": command.description,
                        })
                    })
                })
                .collect();
            if is_json() {
                return emit_json(serde_json::to_value(&commands)?);
            }
            if commands.is_empty() {
                println!("no plugin commands");
            }
            for command in &commands {
                println!(
                    "{} ({}): {}",
                    command["name"].as_str().unwrap_or("?"),
                    command["plugin"].as_str().unwrap_or("?"),
                    command["description"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
    }
}

fn set_enabled(socket: &Path, name: &str, enabled: bool) -> Result<()> {
    let action = if enabled {
        "plugin.enable"
    } else {
        "plugin.disable"
    };
    let response = send_managed(socket, action, serde_json::json!({ "name": name }))?;
    if is_json() {
        return emit_json(response);
    }
    println!("{} {}", if enabled { "enabled" } else { "disabled" }, name);
    Ok(())
}

fn print_plugin(plugin: &crate::plugin::PluginView) {
    println!(
        "{} {} ({}) {} mode={} failure={} signed={} providers={:?} stores={:?} secrets={:?} network={} read={} write={} memory={}MiB cpu={}s processes={} open_files={} [{}]",
        plugin.name,
        plugin.version,
        plugin.kind,
        if plugin.enabled { "enabled" } else { "disabled" },
        plugin.mode.as_str(),
        plugin.on_failure.as_str(),
        plugin.signed,
        plugin.providers,
        plugin.stores,
        plugin.permissions.secrets_read,
        plugin.permissions.network,
        plugin.permissions.filesystem_read.len(),
        plugin.permissions.filesystem_write.len(),
        plugin.permissions.max_memory_mb,
        plugin.permissions.max_cpu_seconds,
        plugin.permissions.max_processes,
        plugin.permissions.max_open_files,
        plugin.path
    );
}
