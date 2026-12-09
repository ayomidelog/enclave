use std::path::Path;

use anyhow::{Context, Result};
use serde_json::json;

use super::{emit_json, is_json};
use crate::cli::{NetworkMeshAddArgs, NetworkMeshListArgs, NetworkMeshRemoveArgs};

fn client(socket: &Path) -> Result<enclave_client::Client> {
    super::super::daemon::ensure_daemon_running_for_action(socket, "sandbox.mesh")?;
    Ok(enclave_client::Client::new(socket))
}

pub(super) fn run_mesh_list(socket: &Path, args: NetworkMeshListArgs) -> Result<()> {
    let handle = client(socket)?;
    let response = handle
        .get(&format!("/v1/sandboxes/{}/mesh/links", args.sandbox))
        .map_err(|error| anyhow::anyhow!("{error:#}"))?;
    if is_json() {
        return emit_json(response);
    }
    let links: Vec<crate::sandbox::MeshLink> = serde_json::from_value(response)?;
    if links.is_empty() {
        println!("no mesh links");
        return Ok(());
    }
    // Show names; ids stay available through --json. A failed lookup falls
    // back to raw ids rather than failing the listing.
    let names = handle
        .get(&format!("/v1/sandboxes/{}/services", args.sandbox))
        .ok()
        .and_then(|services| {
            serde_json::from_value::<Vec<crate::workspace::services::ServiceEntry>>(services).ok()
        })
        .map(|entries| {
            entries
                .into_iter()
                .map(|entry| (entry.workspace_id, entry.workspace_name))
                .collect::<std::collections::HashMap<_, _>>()
        })
        .unwrap_or_default();
    println!("FROM  TO  PORT  PROTOCOL");
    for link in links {
        let from = names
            .get(&link.from_workspace)
            .unwrap_or(&link.from_workspace);
        let to = names.get(&link.to_workspace).unwrap_or(&link.to_workspace);
        println!("{from}  {to}  {}  {}", link.port, link.protocol);
    }
    Ok(())
}

pub(super) fn run_mesh_add(socket: &Path, args: NetworkMeshAddArgs) -> Result<()> {
    let response = client(socket)?
        .post(
            &format!("/v1/sandboxes/{}/mesh/links", args.sandbox),
            Some(&json!({
                "from": args.from,
                "to": args.to,
                "port": args.port,
                "protocol": args.protocol,
            })),
        )
        .map_err(|error| anyhow::anyhow!("{error:#}"))?;
    if is_json() {
        return emit_json(response);
    }
    let links: Vec<crate::sandbox::MeshLink> =
        serde_json::from_value(response).context("decode mesh links")?;
    println!("mesh links: {}", links.len());
    Ok(())
}

pub(super) fn run_mesh_remove(socket: &Path, args: NetworkMeshRemoveArgs) -> Result<()> {
    let response = client(socket)?
        .delete(&format!(
            "/v1/sandboxes/{}/mesh/links?from={}&to={}&port={}&protocol={}",
            args.sandbox, args.from, args.to, args.port, args.protocol
        ))
        .map_err(|error| anyhow::anyhow!("{error:#}"))?;
    if is_json() {
        return emit_json(response);
    }
    let links: Vec<crate::sandbox::MeshLink> =
        serde_json::from_value(response).context("decode mesh links")?;
    println!("mesh links: {}", links.len());
    Ok(())
}
