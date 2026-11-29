use std::path::Path;

use anyhow::Result;

use crate::cli::{OperationCommands, OperationIdArgs, OperationListArgs, OperationWaitArgs};

use super::{emit_json, is_json};

pub(crate) fn run_operation_command(socket: &Path, command: OperationCommands) -> Result<()> {
    let client = enclave_client::Client::new(socket.to_path_buf());
    match command {
        OperationCommands::List(args) => {
            let operation = list(&client, &args)?;
            if is_json() {
                return emit_json(operation);
            }
            let operations = operation.as_array().cloned().unwrap_or_default();
            if operations.is_empty() {
                println!("no operations");
            }
            for operation in operations {
                println!(
                    "{} {} {} {}/{}",
                    operation["operation_id"].as_str().unwrap_or("-"),
                    operation["state"].as_str().unwrap_or("-"),
                    operation["kind"].as_str().unwrap_or("-"),
                    operation["target"]["sandbox"].as_str().unwrap_or("-"),
                    operation["target"]["workspace"].as_str().unwrap_or("-")
                );
            }
            Ok(())
        }
        OperationCommands::Show(args) => {
            let operation = show(&client, &args)?;
            if is_json() {
                return emit_json(operation);
            }
            print_operation(&operation);
            Ok(())
        }
        OperationCommands::Wait(args) => {
            let operation = wait(&client, &args)?;
            if is_json() {
                return emit_json(operation);
            }
            print_operation(&operation);
            Ok(())
        }
        OperationCommands::Cancel(args) => {
            let operation = cancel(&client, &args)?;
            if is_json() {
                return emit_json(operation);
            }
            println!(
                "cancellation requested for {} (state {})",
                operation["operation_id"].as_str().unwrap_or("-"),
                operation["state"].as_str().unwrap_or("-")
            );
            Ok(())
        }
    }
}

fn list(client: &enclave_client::Client, args: &OperationListArgs) -> Result<serde_json::Value> {
    let mut query = format!("limit={}", args.limit.clamp(1, 1000));
    for (name, value) in [
        ("kind", args.kind.as_deref()),
        ("state", args.state.as_deref()),
        ("target", args.target.as_deref()),
    ] {
        if let Some(value) = value {
            query.push('&');
            query.push_str(name);
            query.push('=');
            query.push_str(&encode(value));
        }
    }
    Ok(client.get(&format!("/v1/operations?{query}"))?)
}

fn show(client: &enclave_client::Client, args: &OperationIdArgs) -> Result<serde_json::Value> {
    Ok(client.get(&format!("/v1/operations/{}", encode(&args.operation_id)))?)
}

fn wait(client: &enclave_client::Client, args: &OperationWaitArgs) -> Result<serde_json::Value> {
    Ok(client.get(&format!(
        "/v1/operations/{}/wait?timeout_ms={}",
        encode(&args.operation_id),
        args.timeout_ms.clamp(1, 300_000)
    ))?)
}

fn cancel(client: &enclave_client::Client, args: &OperationIdArgs) -> Result<serde_json::Value> {
    Ok(client.post(
        &format!("/v1/operations/{}/cancel", encode(&args.operation_id)),
        None,
    )?)
}

fn print_operation(operation: &serde_json::Value) {
    println!(
        "{} {} {}",
        operation["operation_id"].as_str().unwrap_or("-"),
        operation["state"].as_str().unwrap_or("-"),
        operation["kind"].as_str().unwrap_or("-")
    );
    if let Some(error) = operation.get("error").filter(|error| !error.is_null()) {
        println!("error: {}", error["message"].as_str().unwrap_or("-"));
    }
}

fn encode(raw: &str) -> String {
    let mut encoded = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}
