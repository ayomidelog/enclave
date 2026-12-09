//! Bearer tokens for remote control access.
//!
//! The commands act on a state directory, like the rest of the auth CLI: mint
//! writes a hash and prints the value once, list shows metadata, revoke
//! deletes. A non-root caller may only touch its own uid; acting for another
//! uid needs root.

use anyhow::Result;

use crate::auth::remote;
use crate::cli::{
    AuthTokenCommands, RemoteTokenCreateArgs, RemoteTokenListArgs, RemoteTokenRevokeArgs,
};
use crate::commands::exit::{CliExit, EXIT_INVALID_INPUT, EXIT_IO};

pub(super) fn run(command: AuthTokenCommands) -> Result<()> {
    match command {
        AuthTokenCommands::Create(args) => create(args),
        AuthTokenCommands::List(args) => list(args),
        AuthTokenCommands::Revoke(args) => revoke(args),
    }
}

fn create(args: RemoteTokenCreateArgs) -> Result<()> {
    check_uid(args.user)?;
    let (id, secret) = remote::mint_token(
        &args.state.state_dir,
        args.user,
        &args.name,
        args.project.as_deref(),
        args.ttl_secs,
    )
    .map_err(|err| CliExit::error(EXIT_IO, format!("{err:#}")))?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "id": id,
            "token": secret,
        }));
    }
    println!("{id}");
    println!("{secret}");
    println!("this value is shown once and cannot be recovered");
    Ok(())
}

fn list(args: RemoteTokenListArgs) -> Result<()> {
    check_uid(args.user)?;
    let tokens = remote::list_tokens(&args.state.state_dir, args.user)
        .map_err(|err| CliExit::error(EXIT_IO, format!("{err:#}")))?;
    if crate::commands::is_json() {
        let slim: Vec<serde_json::Value> = tokens
            .iter()
            .map(|token| {
                serde_json::json!({
                    "id": token.id,
                    "name": token.name,
                    "uid": token.uid,
                    "project": token.project,
                    "created_at": token.created_at,
                    "expires_at": token.expires_at,
                })
            })
            .collect();
        return crate::commands::emit_json(serde_json::to_value(slim)?);
    }
    if tokens.is_empty() {
        println!("no remote tokens");
        return Ok(());
    }
    for token in tokens {
        println!(
            "{} {} uid={} project={} created={} expires={}",
            token.id,
            token.name,
            token.uid,
            token.project.as_deref().unwrap_or("-"),
            token.created_at,
            token
                .expires_at
                .map(|expires| expires.to_string())
                .unwrap_or_else(|| "-".to_string()),
        );
    }
    Ok(())
}

fn revoke(args: RemoteTokenRevokeArgs) -> Result<()> {
    check_uid(args.user)?;
    let removed = remote::revoke_token(&args.state.state_dir, args.user, &args.id)
        .map_err(|err| CliExit::error(EXIT_IO, format!("{err:#}")))?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(serde_json::json!({
            "id": args.id,
            "revoked": removed,
        }));
    }
    if removed {
        println!("revoked {}", args.id);
    } else {
        println!("no such token {}", args.id);
    }
    Ok(())
}

fn check_uid(uid: u32) -> Result<()> {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 && euid != uid {
        return Err(CliExit::error(
            EXIT_INVALID_INPUT,
            "only root may manage another uid's tokens",
        ));
    }
    Ok(())
}
