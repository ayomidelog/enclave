use std::path::Path;

use anyhow::Result;

use crate::cli::PluginCommands;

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
                println!(
                    "{} {} ({}) {} mode={} failure={} signed={} network={} read={} write={} memory={}MiB cpu={}s processes={} open_files={} [{}]",
                    plugin.name,
                    plugin.version,
                    plugin.kind,
                    if plugin.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    plugin.mode.as_str(),
                    plugin.on_failure.as_str(),
                    plugin.signed,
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
            Ok(())
        }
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
    }
}
