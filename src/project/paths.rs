//! Storage paths for a project, with the default project keeping the legacy root.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::DEFAULT_PROJECT;

pub fn root(state_dir: &Path, project: &str) -> PathBuf {
    if project == DEFAULT_PROJECT {
        state_dir.to_path_buf()
    } else {
        state_dir.join("projects").join(project)
    }
}

pub fn sandboxes_dir(state_dir: &Path, project: &str) -> PathBuf {
    root(state_dir, project).join("sandboxes")
}

pub fn operations_dir(state_dir: &Path, project: &str) -> PathBuf {
    root(state_dir, project).join("operations")
}

pub fn templates_dir(state_dir: &Path, project: &str) -> PathBuf {
    root(state_dir, project).join("templates")
}

pub fn audit_file(state_dir: &Path, project: &str) -> PathBuf {
    if project == DEFAULT_PROJECT {
        state_dir.join("audit.log")
    } else {
        root(state_dir, project).join("audit").join("audit.log")
    }
}

pub fn project_dirs(state_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let root = state_dir.join("projects");
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", root.display()))
        }
    };
    let mut projects = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to read {}", root.display()))?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let project = entry.file_name().to_string_lossy().to_string();
        if project == DEFAULT_PROJECT || super::validate_shared_project_name(&project).is_err() {
            continue;
        }
        projects.push((project, entry.path()));
    }
    projects.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(projects)
}

pub fn sandbox_roots(state_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut roots = vec![(
        DEFAULT_PROJECT.to_string(),
        sandboxes_dir(state_dir, DEFAULT_PROJECT),
    )];
    for (project, root) in project_dirs(state_dir)? {
        roots.push((project, root.join("sandboxes")));
    }
    Ok(roots)
}

pub fn operation_roots(state_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut roots = vec![operations_dir(state_dir, DEFAULT_PROJECT)];
    for (_, root) in project_dirs(state_dir)? {
        roots.push(root.join("operations"));
    }
    Ok(roots)
}
