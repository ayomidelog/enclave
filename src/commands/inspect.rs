use std::path::Path;

use anyhow::Result;
use serde_json::json;

use super::{emit_json, is_json, send};

pub(crate) fn run_operation_logs(socket: &Path, operation_id: &str) -> Result<()> {
    let client = enclave_client::Client::new(socket.to_path_buf());
    let value = client.get(&format!("/v1/operations/{operation_id}/logs"))?;
    if is_json() {
        return emit_json(value);
    }
    for line in value["logs"].as_array().cloned().unwrap_or_default() {
        println!(
            "{} {:<5} {} {}",
            line["at"].as_str().unwrap_or("-"),
            line["level"].as_str().unwrap_or("-"),
            line["target"].as_str().unwrap_or("-"),
            line["message"].as_str().unwrap_or("-")
        );
    }
    Ok(())
}

pub(crate) fn run_inspect(socket: &Path, no_redact: bool) -> Result<()> {
    let info = send(socket, "daemon.health", json!({}))?;
    let sandboxes = send(socket, "sandbox.list", json!({}))?;
    let workspaces = send(socket, "workspace.list", json!({}))?;
    let doctor = send(socket, "daemon.doctor", json!({}))?;
    let state_dir = info
        .get("state_dir")
        .and_then(serde_json::Value::as_str)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(crate::paths::default_state_dir);
    let preflight = crate::doctor::preflight(&state_dir, socket);
    let mut data = json!({
        "socket": socket,
        "daemon": info,
        "sandboxes": sandboxes,
        "workspaces": workspaces,
        "doctor": doctor,
        "preflight": preflight,
    });
    if !no_redact {
        redact(&mut data, socket);
    }
    if is_json() {
        return emit_json(data);
    }
    println!("{}", serde_json::to_string_pretty(&data)?);
    Ok(())
}

fn redact(value: &mut serde_json::Value, socket: &Path) {
    let state = socket
        .parent()
        .and_then(Path::parent)
        .map(|path| path.to_string_lossy().to_string());
    let socket = socket.to_string_lossy().to_string();
    redact_value(value, &socket, state.as_deref());
}

fn redact_value(value: &mut serde_json::Value, socket: &str, state: Option<&str>) {
    match value {
        serde_json::Value::String(text) => {
            *text = text.replace(socket, "/run/enclave/manager.sock");
            if let Some(state) = state {
                *text = text.replace(state, "<state-dir>");
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_value(item, socket, state);
            }
        }
        serde_json::Value::Object(object) => {
            for item in object.values_mut() {
                redact_value(item, socket, state);
            }
        }
        _ => {}
    }
}

pub(crate) fn run_trace(socket: &Path, operation_id: &str) -> Result<()> {
    let client = enclave_client::Client::new(socket.to_path_buf());
    let operation = client.get(&format!("/v1/operations/{operation_id}")).ok();
    let audit: serde_json::Value = client.get("/v1/audit?since=0")?;
    let matching = audit
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter(|entry| entry["operation_id"] == operation_id)
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let data = json!({ "operation": operation, "audit": matching });
    if is_json() {
        return emit_json(data);
    }
    println!("{}", serde_json::to_string_pretty(&data)?);
    Ok(())
}

pub(crate) fn run_bug_report(socket: &Path, output: Option<std::path::PathBuf>) -> Result<()> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    let info = send(socket, "daemon.health", json!({}))?;
    let doctor = send(socket, "daemon.doctor", json!({}))?;
    let sandboxes = send(socket, "sandbox.list", json!({}))?;
    let workspaces = send(socket, "workspace.list", json!({}))?;
    let state_dir = info
        .get("state_dir")
        .and_then(serde_json::Value::as_str)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(crate::paths::default_state_dir);
    let preflight = crate::doctor::preflight(&state_dir, socket);
    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "daemon": info,
        "doctor": doctor,
        "sandboxes": sandboxes,
        "workspaces": workspaces,
        "preflight": preflight,
    });
    let path = output.unwrap_or_else(|| {
        std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join("enclave-bug-report.tar.gz")
    });
    let file = std::fs::File::create(&path)?;
    let encoder = GzEncoder::new(file, Compression::default());
    let mut archive = tar::Builder::new(encoder);
    let bytes = serde_json::to_vec_pretty(&report)?;
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    archive.append_data(&mut header, "report.json", bytes.as_slice())?;
    if let Some(log) = socket.parent().map(|path| path.join("daemon.log")) {
        if let Ok(bytes) = std::fs::read(&log) {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            archive.append_data(&mut header, "daemon.log", bytes.as_slice())?;
        }
    }
    let encoder = archive.into_inner()?;
    let mut file = encoder.finish()?;
    file.flush()?;
    if is_json() {
        return emit_json(json!({ "path": path }));
    }
    println!("wrote {}", path.display());
    Ok(())
}

pub(crate) fn run_completions(shell: clap_complete::Shell) -> Result<()> {
    use clap::CommandFactory;
    use std::io::Write;
    let mut command = crate::cli::Cli::command();
    let mut buffer = Vec::new();
    clap_complete::generate(shell, &mut command, "enclave", &mut buffer);
    let _ = std::io::stdout().write_all(&buffer);
    Ok(())
}
