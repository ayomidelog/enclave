use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const DEFAULT_TTL: Duration = Duration::from_secs(60);
const MAX_TTL: Duration = Duration::from_secs(3600);
const LEASE_STORE_NAME: &str = "leases.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeaseTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OnRelease {
    #[serde(default = "default_release")]
    pub workspaces: String,
    #[serde(default)]
    pub if_last: Option<String>,
}

impl Default for OnRelease {
    fn default() -> Self {
        Self {
            workspaces: "keep".to_string(),
            if_last: None,
        }
    }
}

fn default_release() -> String {
    "keep".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LeaseView {
    pub lease_id: String,
    pub holder: String,
    pub target: LeaseTarget,
    pub expires_at: String,
    pub ttl_ms: u64,
    pub on_release: OnRelease,
    pub uid: u32,
    #[serde(default)]
    pub connection_bound: bool,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub best_effort: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedLease {
    view: LeaseView,
}

struct Lease {
    view: LeaseView,
    expires: Instant,
}

struct Handoff {
    view: LeaseView,
    deadline: Instant,
}

#[derive(Default)]
struct State {
    leases: HashMap<String, Lease>,
    handoff: HashMap<String, Handoff>,
}

pub struct LeaseManager {
    state: Mutex<State>,
    changed: Condvar,
    store: Option<PathBuf>,
}

impl Default for LeaseManager {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            store: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LeaseRequest {
    pub uid: u32,
    pub target: LeaseTarget,
    pub holder: String,
    pub ttl: Option<Duration>,
    pub on_release: OnRelease,
    pub connection_bound: bool,
    pub project: String,
}

impl LeaseManager {
    pub fn open(state_dir: &Path) -> Self {
        let store = state_dir.join(LEASE_STORE_NAME);
        let mut manager = Self {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            store: Some(store),
        };
        manager.load(crate::deadlines::lease_handoff().get());
        manager
    }

    #[cfg(test)]
    pub fn open_with_handoff(state_dir: &Path, handoff: Duration) -> Self {
        let store = state_dir.join(LEASE_STORE_NAME);
        let mut manager = Self {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            store: Some(store),
        };
        manager.load(handoff);
        manager
    }

    pub fn acquire(&self, request: LeaseRequest) -> LeaseView {
        let LeaseRequest {
            uid,
            target,
            holder,
            ttl,
            on_release,
            connection_bound,
            project,
        } = request;
        let ttl = ttl
            .unwrap_or(DEFAULT_TTL)
            .min(MAX_TTL)
            .max(Duration::from_millis(1));
        let id = uuid::Uuid::new_v4().to_string();
        let view = LeaseView {
            lease_id: id.clone(),
            holder: holder.clone(),
            target: target.clone(),
            expires_at: (Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default())
                .to_rfc3339_opts(SecondsFormat::Millis, true),
            ttl_ms: ttl.as_millis() as u64,
            on_release,
            uid,
            connection_bound,
            project: project.clone(),
            best_effort: !connection_bound,
        };
        let mut state = self.lock();
        state.handoff.retain(|_, pending| {
            !(pending.view.project == project
                && pending.view.target == target
                && pending.view.holder == holder)
        });
        state.leases.insert(
            id,
            Lease {
                view: view.clone(),
                expires: Instant::now() + ttl,
            },
        );
        drop(state);
        self.save();
        self.changed.notify_all();
        crate::metrics::lease_event("acquired");
        view
    }

    pub fn renew_for(&self, id: &str, project: &str, ttl: Option<Duration>) -> Option<LeaseView> {
        let mut state = self.lock();
        let lease = state.leases.get_mut(id)?;
        if lease.view.project != project {
            return None;
        }
        // An explicit TTL restates the lease's lifetime from now, clamped and
        // floored exactly like acquire. Omitted keeps the lease's own TTL.
        let ttl = ttl
            .map(|ttl| ttl.min(MAX_TTL).max(Duration::from_millis(1)))
            .unwrap_or_else(|| Duration::from_millis(lease.view.ttl_ms));
        lease.view.ttl_ms = ttl.as_millis() as u64;
        lease.expires = Instant::now() + ttl;
        lease.view.expires_at = (Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default())
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        let view = lease.view.clone();
        drop(state);
        self.save();
        Some(view)
    }

    pub fn release(&self, id: &str) -> Option<LeaseView> {
        let view = self.lock().leases.remove(id).map(|lease| lease.view);
        if view.is_some() {
            self.save();
            self.changed.notify_all();
            crate::metrics::lease_event("released");
        }
        view
    }

    pub fn release_for(&self, id: &str, project: &str) -> Option<LeaseView> {
        let mut state = self.lock();
        if state
            .leases
            .get(id)
            .is_none_or(|lease| lease.view.project != project)
        {
            return None;
        }
        let view = state.leases.remove(id).map(|lease| lease.view);
        drop(state);
        if view.is_some() {
            self.save();
            self.changed.notify_all();
            crate::metrics::lease_event("released");
        }
        view
    }

    #[cfg(test)]
    pub fn list(&self) -> Vec<LeaseView> {
        self.list_for(crate::project::current().as_str())
    }

    pub fn list_for(&self, project: &str) -> Vec<LeaseView> {
        let now = Instant::now();
        let state = self.lock();
        let mut leases = state
            .leases
            .values()
            .filter(|lease| {
                lease.view.project == project
                    && (lease.view.connection_bound || lease.expires > now)
            })
            .map(|lease| lease.view.clone())
            .collect::<Vec<_>>();
        leases.sort_by(|left, right| left.lease_id.cmp(&right.lease_id));
        leases
    }

    pub fn expire(&self) -> Vec<LeaseView> {
        let now = Instant::now();
        let mut state = self.lock();
        let expired = state
            .leases
            .iter()
            .filter(|(_, lease)| !lease.view.connection_bound && lease.expires <= now)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        let views = expired
            .into_iter()
            .filter_map(|id| state.leases.remove(&id).map(|lease| lease.view))
            .collect::<Vec<_>>();
        drop(state);
        if !views.is_empty() {
            self.save();
            self.changed.notify_all();
            for _ in &views {
                crate::metrics::lease_event("expired");
            }
        }
        views
    }

    pub fn expire_handoff(&self) -> Vec<LeaseView> {
        let now = Instant::now();
        let mut state = self.lock();
        let timed_out = state
            .handoff
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        let views = timed_out
            .into_iter()
            .filter_map(|id| state.handoff.remove(&id).map(|pending| pending.view))
            .collect::<Vec<_>>();
        drop(state);
        if !views.is_empty() {
            self.save();
            self.changed.notify_all();
        }
        views
    }

    pub fn blocking_workspace_name_in(&self, project: &str, workspace: &str) -> Option<LeaseView> {
        let now = Instant::now();
        let state = self.lock();
        state
            .leases
            .values()
            .find(|lease| {
                lease.view.project == project
                    && (lease.view.connection_bound || lease.expires > now)
                    && lease.view.target.workspace.as_deref() == Some(workspace)
            })
            .map(|lease| lease.view.clone())
    }

    pub fn blocking_lease(
        &self,
        sandbox: Option<&str>,
        workspace: Option<&str>,
    ) -> Option<LeaseView> {
        self.blocking_lease_in(crate::project::current().as_str(), sandbox, workspace)
    }

    pub fn blocking_lease_in(
        &self,
        project: &str,
        sandbox: Option<&str>,
        workspace: Option<&str>,
    ) -> Option<LeaseView> {
        let state = self.lock();
        find_blocking(&state, project, sandbox, workspace)
    }

    pub fn blocking_project_lease_in(&self, project: &str) -> Option<LeaseView> {
        let now = Instant::now();
        let state = self.lock();
        state
            .leases
            .values()
            .filter(|lease| {
                lease.view.project == project
                    && (lease.view.connection_bound || lease.expires > now)
            })
            .find(|lease| lease.view.target.project.as_deref() == Some(project))
            .map(|lease| lease.view.clone())
    }

    pub fn wait_until_free(
        &self,
        project: &str,
        sandbox: Option<&str>,
        workspace: Option<&str>,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.lock();
        loop {
            if find_blocking(&state, project, sandbox, workspace).is_none() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
    }

    pub fn wait_until_project_free(&self, project: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.lock();
        loop {
            let now = Instant::now();
            let blocked = state
                .leases
                .values()
                .filter(|lease| {
                    lease.view.project == project
                        && (lease.view.connection_bound || lease.expires > now)
                })
                .any(|lease| lease.view.target.project.as_deref() == Some(project));
            if !blocked {
                return true;
            }
            if now >= deadline {
                return false;
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn load(&mut self, handoff: Duration) {
        let Some(store) = self.store.as_deref() else {
            return;
        };
        let raw = match std::fs::read(store) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                tracing::warn!("failed to read the lease store: {error:#}");
                return;
            }
        };
        let persisted: Vec<PersistedLease> = match serde_json::from_slice(&raw) {
            Ok(leases) => leases,
            Err(error) => {
                tracing::warn!("failed to parse the lease store: {error}");
                return;
            }
        };
        let now = Instant::now();
        let mut state = self.lock();
        for entry in persisted {
            if entry.view.connection_bound {
                state.handoff.insert(
                    entry.view.lease_id.clone(),
                    Handoff {
                        view: entry.view,
                        deadline: now + handoff,
                    },
                );
                continue;
            }
            let remaining = remaining_ttl(&entry.view);
            state.leases.insert(
                entry.view.lease_id.clone(),
                Lease {
                    view: entry.view,
                    expires: now + remaining,
                },
            );
        }
    }

    fn save(&self) {
        let Some(store) = self.store.as_deref() else {
            return;
        };
        let state = self.lock();
        let leases = state
            .leases
            .values()
            .map(|lease| PersistedLease {
                view: lease.view.clone(),
            })
            .collect::<Vec<_>>();
        drop(state);
        let raw = match serde_json::to_vec_pretty(&leases) {
            Ok(raw) => raw,
            Err(error) => {
                tracing::warn!("failed to encode the lease store: {error}");
                return;
            }
        };
        let tmp = store.with_extension("json.tmp");
        if let Err(error) = std::fs::write(&tmp, &raw).and_then(|()| std::fs::rename(&tmp, store)) {
            tracing::warn!("failed to write the lease store: {error:#}");
        }
    }
}

fn find_blocking(
    state: &State,
    project: &str,
    sandbox: Option<&str>,
    workspace: Option<&str>,
) -> Option<LeaseView> {
    let now = Instant::now();
    let matches = |view: &LeaseView| {
        view.project == project
            && match workspace {
                Some(workspace) => {
                    view.target.workspace.as_deref() == Some(workspace)
                        && view.target.sandbox.as_deref() == sandbox
                }
                None => {
                    view.target.sandbox.as_deref() == sandbox && view.target.workspace.is_none()
                }
            }
    };
    state
        .leases
        .values()
        .filter(|lease| lease.view.connection_bound || lease.expires > now)
        .map(|lease| &lease.view)
        .chain(
            state
                .handoff
                .values()
                .filter(|pending| pending.deadline > now)
                .map(|pending| &pending.view),
        )
        .find(|view| matches(view))
        .cloned()
}

fn remaining_ttl(view: &LeaseView) -> Duration {
    view.expires_at
        .parse::<chrono::DateTime<Utc>>()
        .ok()
        .and_then(|expires| (expires - Utc::now()).to_std().ok())
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "../../tests/src/daemon/lease_manager.rs"]
mod tests;
