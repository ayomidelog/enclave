//! Projects that share one daemon and one socket.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

pub const DEFAULT_PROJECT: &str = "default";
const FILE_VERSION: u32 = 1;
const REQUEST_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProjectRole {
    Viewer,
    Operator,
    Admin,
}

impl ProjectRole {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "viewer" => Ok(Self::Viewer),
            "operator" => Ok(Self::Operator),
            "admin" => Ok(Self::Admin),
            _ => bail!("project role must be viewer, operator, or admin"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn allows(self, action: &str) -> bool {
        match self {
            Self::Admin => true,
            Self::Operator => {
                if let Some(granted) = operator_network_action(action) {
                    return granted;
                }
                !is_host_global_action(action)
                    && (!action.starts_with("project.")
                        || matches!(action, "project.list" | "project.get" | "project.usage"))
            }
            Self::Viewer => VIEWER_ACTIONS.contains(&action),
        }
    }
}

/// Operator network grants: workspace policy, lists, and modes are
/// theirs; project/system layers and the CA need an admin. `None`
/// for non-network actions (the caller's default applies).
fn operator_network_action(action: &str) -> Option<bool> {
    match action {
        "network.read"
        | "network.validate"
        | "network.explain"
        | "network.write.workspace"
        | "network.lists.write"
        | "network.mode.set" => Some(true),
        "network.write.project" | "network.write.system" | "network.ca.manage" => Some(false),
        _ => None,
    }
}

pub fn is_host_global_action(action: &str) -> bool {
    matches!(
        action,
        "policy.get"
            | "policy.set_default"
            | "policy.allow"
            | "policy.deny"
            | "policy.clear"
            | "auth.list"
            | "auth.store"
            | "auth.remove"
            | "registry.repair"
            | "init"
            | "daemon.doctor"
            | "daemon.doctor.repair"
            | "host.preflight"
            | "shutdown"
            | "plugin.list"
            | "plugin.install"
            | "plugin.enable"
            | "plugin.disable"
            | "plugin.logs"
            | "plugin.permissions"
            | "plugin.key.list"
            | "plugin.key.remove"
            | "daemon.log_level"
            | "sandbox.wipe"
            | "workspace.wipe"
    )
}

const VIEWER_ACTIONS: &[&str] = &[
    "ping",
    "daemon.health",
    "daemon.info",
    "audit.list",
    "audit.verify",
    "events.stream",
    "project.list",
    "project.get",
    "project.usage",
    "sandbox.list",
    "sandbox.status",
    "workspace.list",
    "workspace.status",
    "workspace.stats",
    "workspace.stats.list",
    "workspace.logs",
    "workspace.runtime",
    "workspace.jobs.list",
    "workspace.port.list",
    "workspace.snapshot.list",
    "workspace.network.get",
    "network.validate",
    "network.explain",
    "network.read",
    "template.list",
    "template.get",
    "process.list",
    "lease.list",
    "lease.get",
    "operation.list",
    "operation.get",
    "operation.wait",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ProjectQuotas {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_workspaces: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_running_workspaces: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests_per_minute: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_snapshots: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_templates: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedProject {
    pub name: String,
    pub created_at: String,
    #[serde(default)]
    pub quotas: ProjectQuotas,
    #[serde(default)]
    pub members: BTreeMap<u32, ProjectRole>,
    #[serde(default)]
    pub network_ceiling: crate::network::policy::NetworkCeiling,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProjectFile {
    version: u32,
    projects: BTreeMap<String, SharedProject>,
}

struct CatalogState {
    projects: BTreeMap<String, SharedProject>,
    requests: BTreeMap<String, VecDequeRequest>,
    total_requests: BTreeMap<String, u64>,
}

#[derive(Default)]
struct VecDequeRequest {
    window: std::collections::VecDeque<Instant>,
}

pub struct ProjectCatalog {
    path: std::path::PathBuf,
    state: Mutex<CatalogState>,
}

impl ProjectCatalog {
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join("projects.json");
        let mut projects = match std::fs::read(&path) {
            Ok(raw) => {
                let file: ProjectFile = serde_json::from_slice(&raw)
                    .with_context(|| format!("failed to parse {}", path.display()))?;
                if file.version != FILE_VERSION {
                    bail!("unsupported projects file version {}", file.version);
                }
                file.projects
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to read {}", path.display()))
            }
        };
        projects
            .entry(DEFAULT_PROJECT.to_string())
            .or_insert_with(|| SharedProject {
                name: DEFAULT_PROJECT.to_string(),
                created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                quotas: ProjectQuotas::default(),
                members: BTreeMap::new(),
                network_ceiling: crate::network::policy::NetworkCeiling::default(),
            });
        Ok(Self {
            path,
            state: Mutex::new(CatalogState {
                projects,
                requests: BTreeMap::new(),
                total_requests: BTreeMap::new(),
            }),
        })
    }

    pub fn list(&self) -> Vec<SharedProject> {
        self.lock().projects.values().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Option<SharedProject> {
        self.lock().projects.get(name).cloned()
    }

    pub fn role_for(&self, name: &str, uid: u32) -> Option<ProjectRole> {
        if name == DEFAULT_PROJECT {
            let state = self.lock();
            if uid == 0 {
                return Some(ProjectRole::Admin);
            }
            if state.projects.len() <= 1 {
                return Some(ProjectRole::Admin);
            }
            return state.projects.get(name)?.members.get(&uid).copied();
        }
        self.get(name)?.members.get(&uid).copied()
    }

    pub fn create(
        &self,
        name: &str,
        quotas: ProjectQuotas,
        creator: Option<u32>,
    ) -> Result<SharedProject> {
        validate_project_name(name)?;
        if name == DEFAULT_PROJECT {
            bail!("the default project already exists");
        }
        let mut state = self.lock();
        if state.projects.contains_key(name) {
            bail!("project '{name}' already exists");
        }
        let mut members = BTreeMap::new();
        if let Some(uid) = creator {
            members.insert(uid, ProjectRole::Admin);
        }
        let project = SharedProject {
            name: name.to_string(),
            created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            quotas,
            members,
            network_ceiling: crate::network::policy::NetworkCeiling::default(),
        };
        state.projects.insert(name.to_string(), project.clone());
        persist_or_rollback(&self.path, &mut state, name, None)?;
        Ok(project)
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        if name == DEFAULT_PROJECT {
            bail!("the default project cannot be removed");
        }
        let mut state = self.lock();
        let removed_project = state.projects.remove(name);
        let removed = removed_project.is_some();
        state.requests.remove(name);
        state.total_requests.remove(name);
        if removed {
            persist_or_rollback(&self.path, &mut state, name, removed_project.as_ref())?;
        }
        Ok(removed)
    }

    pub fn set_role(&self, name: &str, uid: u32, role: ProjectRole) -> Result<SharedProject> {
        let mut state = self.lock();
        let before = state
            .projects
            .get(name)
            .cloned()
            .with_context(|| format!("project '{name}' was not found"))?;
        let project = state
            .projects
            .get_mut(name)
            .with_context(|| format!("project '{name}' was not found"))?;
        project.members.insert(uid, role);
        let project = project.clone();
        persist_or_rollback(&self.path, &mut state, name, Some(&before))?;
        Ok(project)
    }

    pub fn remove_role(&self, name: &str, uid: u32) -> Result<SharedProject> {
        let mut state = self.lock();
        let before = state
            .projects
            .get(name)
            .cloned()
            .with_context(|| format!("project '{name}' was not found"))?;
        let project = state
            .projects
            .get_mut(name)
            .with_context(|| format!("project '{name}' was not found"))?;
        project.members.remove(&uid);
        let project = project.clone();
        persist_or_rollback(&self.path, &mut state, name, Some(&before))?;
        Ok(project)
    }

    pub fn network_ceiling(&self, name: &str) -> crate::network::policy::NetworkCeiling {
        self.lock()
            .projects
            .get(name)
            .map(|project| project.network_ceiling.clone())
            .unwrap_or_default()
    }

    pub fn set_network_ceiling(
        &self,
        name: &str,
        ceiling: crate::network::policy::NetworkCeiling,
    ) -> Result<SharedProject> {
        let mut state = self.lock();
        let before = state
            .projects
            .get(name)
            .cloned()
            .with_context(|| format!("project '{name}' was not found"))?;
        let project = state
            .projects
            .get_mut(name)
            .with_context(|| format!("project '{name}' was not found"))?;
        project.network_ceiling = ceiling;
        let project = project.clone();
        persist_or_rollback(&self.path, &mut state, name, Some(&before))?;
        Ok(project)
    }

    pub fn check_request(&self, name: &str) -> bool {
        let Some(project) = self.get(name) else {
            return false;
        };
        let Some(limit) = project.quotas.max_requests_per_minute else {
            self.lock()
                .total_requests
                .entry(name.to_string())
                .and_modify(|count| *count += 1)
                .or_insert(1);
            return true;
        };
        let mut state = self.lock();
        let now = Instant::now();
        let counter = state.requests.entry(name.to_string()).or_default();
        while counter
            .window
            .front()
            .is_some_and(|at| now.duration_since(*at) > REQUEST_WINDOW)
        {
            counter.window.pop_front();
        }
        if counter.window.len() as u64 >= limit {
            return false;
        }
        counter.window.push_back(now);
        *state.total_requests.entry(name.to_string()).or_insert(0) += 1;
        true
    }

    pub fn total_requests(&self, name: &str) -> u64 {
        self.lock().total_requests.get(name).copied().unwrap_or(0)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CatalogState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }
}

/// Write the catalog file from borrowed state. Callers hold the catalog
/// lock across this so the file can never regress to an older snapshot.
fn persist_locked(path: &Path, projects: &BTreeMap<String, SharedProject>) -> Result<()> {
    let file = ProjectFile {
        version: FILE_VERSION,
        projects: projects.clone(),
    };
    crate::fsutil::write_file_atomic(path, &serde_json::to_vec_pretty(&file)?, 0o600)
        .with_context(|| format!("failed to write {}", path.display()))
}

/// Persist under the held lock, rolling the in-memory mutation back when
/// the write fails so an Err never leaves an applied-but-unstored change.
fn persist_or_rollback(
    path: &Path,
    state: &mut CatalogState,
    name: &str,
    before: Option<&SharedProject>,
) -> Result<()> {
    match persist_locked(path, &state.projects) {
        Ok(()) => Ok(()),
        Err(error) => {
            match before {
                Some(project) => {
                    state.projects.insert(name.to_string(), project.clone());
                }
                None => {
                    state.projects.remove(name);
                }
            }
            Err(error)
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectUsage {
    pub project: String,
    pub total_sandboxes: usize,
    pub total_workspaces: usize,
    pub running_workspaces: usize,
    pub workspace_seconds: f64,
    pub memory_byte_seconds: f64,
    pub cpu_percent_seconds: f64,
    pub disk_byte_seconds: f64,
    pub total_requests: u64,
    pub allocated_disk_bytes: u64,
    pub running_memory_bytes: u64,
    pub running_cpu_percent: f64,
    pub running_process_limit: u64,
    pub total_snapshots: usize,
    pub total_templates: usize,
    pub quotas: ProjectQuotas,
}

pub fn usage(state_dir: &Path, catalog: &ProjectCatalog, project: &str) -> Result<ProjectUsage> {
    let (
        total_sandboxes,
        total_workspaces,
        running_workspaces,
        allocated_disk_bytes,
        running_memory_bytes,
        running_cpu_percent,
        running_processes,
    ) = crate::registry::with_registry(state_dir, |registry| {
        let mut sandboxes = 0;
        let mut total = 0;
        let mut running = 0;
        let mut disk = 0u64;
        let mut memory = 0u64;
        let mut cpu = 0.0f64;
        let mut processes = 0u64;
        for sandbox in registry.sandboxes.values() {
            if sandbox_project(&sandbox.metadata) != project {
                continue;
            }
            sandboxes += 1;
            total += sandbox.workspaces.len();
            for workspace in sandbox.workspaces.values() {
                disk = disk.saturating_add(workspace.limits.disk_bytes.unwrap_or(0));
                if !matches!(
                    workspace.status,
                    crate::workspace::WorkspaceStatus::Running
                        | crate::workspace::WorkspaceStatus::Paused
                ) {
                    continue;
                }
                running += 1;
                memory = memory.saturating_add(workspace.limits.memory_bytes.unwrap_or(0));
                cpu += workspace.limits.cpu_percent.unwrap_or(0.0);
                processes = processes.saturating_add(workspace.limits.max_processes.unwrap_or(0));
            }
        }
        Ok((sandboxes, total, running, disk, memory, cpu, processes))
    })?;
    let total_snapshots = crate::workspace::count_project_snapshots(state_dir, project)?;
    let total_templates = crate::workspace::count_templates(state_dir, project)?;
    let totals = super::accounting::totals_for(state_dir, project);
    Ok(ProjectUsage {
        project: project.to_string(),
        total_sandboxes,
        total_workspaces,
        running_workspaces,
        workspace_seconds: totals.workspace_seconds,
        memory_byte_seconds: totals.memory_byte_seconds,
        cpu_percent_seconds: totals.cpu_percent_seconds,
        disk_byte_seconds: totals.disk_byte_seconds,
        total_requests: catalog.total_requests(project),
        allocated_disk_bytes,
        running_memory_bytes,
        running_cpu_percent,
        running_process_limit: running_processes,
        total_snapshots,
        total_templates,
        quotas: catalog
            .get(project)
            .map(|project| project.quotas)
            .unwrap_or_default(),
    })
}

pub fn sandbox_project_for_id(state_dir: &Path, sandbox_id: &str) -> Result<Option<String>> {
    crate::registry::with_registry(state_dir, |registry| {
        Ok(registry
            .sandboxes
            .get(sandbox_id)
            .map(|sandbox| sandbox_project(&sandbox.metadata)))
    })
}

pub fn validate_project_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 63
        && name != "."
        && name != ".."
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        });
    if !valid {
        bail!("project name must be 1-63 ASCII letters, digits, '-', '_', or '.'");
    }
    Ok(())
}

pub fn sandbox_project(sandbox: &crate::sandbox::SandboxMetadata) -> String {
    let path = Path::new(&sandbox.sandbox_path).join("project");
    match std::fs::read_to_string(&path) {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        Ok(_) => {
            // An empty file should not exist (writes are atomic now); a
            // silent default would misattribute the sandbox, so say so.
            tracing::warn!(
                "sandbox project file {} is empty; attributing sandbox to the default project",
                path.display()
            );
            DEFAULT_PROJECT.to_string()
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DEFAULT_PROJECT.to_string(),
        Err(error) => {
            tracing::warn!(
                "cannot read sandbox project file {} ({error}); attributing sandbox to the default project",
                path.display()
            );
            DEFAULT_PROJECT.to_string()
        }
    }
}

pub fn write_sandbox_project(
    sandbox: &crate::sandbox::SandboxMetadata,
    project: &str,
) -> Result<()> {
    if project == DEFAULT_PROJECT {
        return Ok(());
    }
    let path = Path::new(&sandbox.sandbox_path).join("project");
    // Atomic: a crash mid-write previously left an empty file that
    // sandbox_project then silently defaulted to the default project.
    crate::fsutil::write_file_atomic(&path, format!("{project}\n").as_bytes(), 0o644)
        .with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(test)]
#[path = "../../tests/src/project/shared.rs"]
mod tests;
