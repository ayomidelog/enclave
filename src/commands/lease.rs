use std::path::Path;

use anyhow::Result;
use enclave_client::Client;

use crate::cli::LeaseCommands;

use super::{emit_json, is_json};

pub(crate) fn run_lease_command(socket: &Path, command: LeaseCommands) -> Result<()> {
    let client = Client::new(socket.to_path_buf());
    match command {
        LeaseCommands::List => {
            let value = client.get("/v1/leases")?;
            if is_json() {
                return emit_json(value);
            }
            let leases = value.as_array().cloned().unwrap_or_default();
            if leases.is_empty() {
                println!("no leases");
                return Ok(());
            }
            for lease in leases {
                let target = match (
                    lease["target"]["sandbox"].as_str(),
                    lease["target"]["workspace"].as_str(),
                ) {
                    (Some(sandbox), Some(workspace)) => format!("{sandbox}/{workspace}"),
                    (Some(sandbox), None) => sandbox.to_string(),
                    _ => "-".to_string(),
                };
                println!(
                    "{} {} {} expires {}",
                    lease["lease_id"].as_str().unwrap_or("-"),
                    lease["holder"].as_str().unwrap_or("-"),
                    target,
                    lease["expires_at"].as_str().unwrap_or("-"),
                );
            }
            Ok(())
        }
        LeaseCommands::Revoke(args) => {
            let value = client.delete(&format!("/v1/leases/{}", args.lease_id))?;
            if is_json() {
                return emit_json(value);
            }
            println!(
                "lease {} {}",
                args.lease_id,
                if value["released"].as_bool().unwrap_or(false) {
                    "released"
                } else {
                    "not released"
                }
            );
            Ok(())
        }
    }
}
