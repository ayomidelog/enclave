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
                json!({ "since": args.since, "action": args.action }),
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
