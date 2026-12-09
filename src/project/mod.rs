pub mod accounting;
mod context;
pub mod history;
mod paths;
mod shared;

pub use context::{current, ProjectScope};
pub use paths::{
    audit_file, operation_roots, operations_dir, project_dirs, root as project_root, sandbox_roots,
    sandboxes_dir, templates_dir,
};
pub use shared::{
    is_host_global_action, sandbox_project, sandbox_project_for_id, usage as project_usage,
    validate_project_name as validate_shared_project_name, write_sandbox_project, ProjectCatalog,
    ProjectQuotas, ProjectRole, ProjectUsage, SharedProject, DEFAULT_PROJECT,
};

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    pub created_at: String,
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub pid_file: PathBuf,
}

pub fn project_home() -> PathBuf {
    std::env::var_os("ENCLAVE_PROJECT_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("XDG_DATA_HOME").map(|home| Path::new(&home).join("enclave/projects"))
        })
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| Path::new(&home).join(".local/share/enclave/projects"))
        })
        .unwrap_or_else(|| PathBuf::from("/var/lib/enclave/projects"))
}

pub fn create(name: &str) -> Result<Project> {
    validate_name(name)?;
    let root = project_home().join(name);
    if root.exists() {
        bail!("project '{name}' already exists at {}", root.display());
    }
    std::fs::create_dir_all(&root)
        .with_context(|| format!("failed to create {}", root.display()))?;
    let project = Project {
        name: name.to_string(),
        created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        state_dir: root.join("state"),
        socket_path: root.join("manager.sock"),
        pid_file: root.join("manager.pid"),
    };
    let raw = serde_json::to_vec_pretty(&project)?;
    if let Err(error) = crate::fsutil::write_file_atomic(&root.join("project.json"), &raw, 0o644) {
        // Remove the just-created root: leaving it behind makes every
        // retry report "already exists" for a directory list() cannot
        // even show (no project.json inside).
        if !root.join("project.json").exists() {
            let _ = std::fs::remove_dir_all(&root);
        }
        return Err(error);
    }
    Ok(project)
}

pub fn get(name: &str) -> Result<Project> {
    validate_name(name)?;
    let path = project_home().join(name).join("project.json");
    let raw = std::fs::read(&path).with_context(|| format!("project '{name}' was not found"))?;
    Ok(serde_json::from_slice(&raw)?)
}

pub fn list() -> Result<Vec<Project>> {
    let root = project_home();
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", root.display()))
        }
    };
    let mut projects = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        if let Ok(project) = get(&entry.file_name().to_string_lossy()) {
            projects.push(project);
        }
    }
    projects.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(projects)
}

pub fn start(name: &str) -> Result<Project> {
    let project = get(name)?;
    let output = std::process::Command::new(
        std::env::current_exe().context("failed to resolve the enclave binary")?,
    )
    .arg("--socket")
    .arg(&project.socket_path)
    .arg("daemon")
    .arg("start")
    .arg("--state-dir")
    .arg(&project.state_dir)
    .arg("--pid-file")
    .arg(&project.pid_file)
    .arg("--wait-secs")
    .arg("20")
    .output()
    .context("failed to start the project daemon")?;
    if !output.status.success() {
        bail!(
            "project daemon failed to start: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(project)
}

pub fn shutdown(project: &Project) -> Result<()> {
    match crate::client::send_request(&project.socket_path, "shutdown", serde_json::json!({})) {
        Ok(_) => Ok(()),
        Err(error) if crate::client::is_daemon_unreachable(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn destroy(name: &str) -> Result<()> {
    let project = get(name)?;
    shutdown(&project)?;
    let root = project_home().join(name);
    std::fs::remove_dir_all(&root).with_context(|| format!("failed to remove {}", root.display()))
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 63
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains("..")
        || name.chars().any(char::is_control)
    {
        bail!("project name must be a plain name of 1-63 characters");
    }
    Ok(())
}
