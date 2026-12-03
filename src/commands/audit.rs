use std::path::Path;

use anyhow::Result;
use serde_json::json;

use crate::cli::AuditCommands;

use super::{emit_json, is_json, send_managed};

pub(crate) fn run_audit_command(socket: &Path, command: AuditCommands) -> Result<()> {
    match command {
        AuditCommands::List(args) => {
            let response = send_managed(
                socket,
                "audit.list",
                json!({ "since": args.since, "action": args.action, "actor": args.actor, "operation_id": args.operation_id }),
            )?;
            if is_json() {
                return emit_json(response);
            }
            let entries: Vec<crate::audit::AuditEntry> = serde_json::from_value(response)?;
            if entries.is_empty() {
                println!("no audit entries");
            }
            for entry in entries {
                println!(
                    "{} {} uid={} {} {} {}",
                    entry.seq, entry.ts, entry.actor_uid, entry.action, entry.target, entry.result
                );
            }
            Ok(())
        }
        AuditCommands::Export(args) => {
            let response = send_managed(
                socket,
                "audit.list",
                json!({ "since": args.since, "action": args.action, "actor": args.actor, "operation_id": args.operation_id }),
            )?;
            let entries: Vec<crate::audit::AuditEntry> = serde_json::from_value(response)?;
            let mut output = String::new();
            for entry in &entries {
                output.push_str(&serde_json::to_string(entry)?);
                output.push('\n');
            }
            if let Some(path) = args.output {
                std::fs::write(&path, output).map_err(|error| {
                    anyhow::anyhow!("failed to write {}: {error}", path.display())
                })?;
                if is_json() {
                    return emit_json(json!({ "entries": entries.len(), "path": path }));
                }
                println!(
                    "exported {} audit entries to {}",
                    entries.len(),
                    path.display()
                );
            } else {
                print!("{output}");
            }
            Ok(())
        }
        AuditCommands::Verify => {
            let response = send_managed(socket, "audit.verify", json!({}))?;
            if is_json() {
                return emit_json(response);
            }
            let report: crate::audit::AuditVerify = serde_json::from_value(response)?;
            if report.ok {
                println!("audit chain verified ({} entries)", report.entries);
                Ok(())
            } else {
                anyhow::bail!(
                    "audit chain is broken: {}",
                    report.error.unwrap_or_else(|| "unknown error".to_string())
                )
            }
        }
    }
}
