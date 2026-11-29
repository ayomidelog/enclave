use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

const DEFAULT_TTL: Duration = Duration::from_secs(60);
const MAX_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize)]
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
}

struct Lease {
    view: LeaseView,
    expires: Instant,
}

#[derive(Default)]
struct State {
    leases: HashMap<String, Lease>,
}

#[derive(Default)]
pub struct LeaseManager {
    state: Mutex<State>,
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
            holder,
            target,
            expires_at: (Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default())
                .to_rfc3339_opts(SecondsFormat::Millis, true),
            ttl_ms: ttl.as_millis() as u64,
            on_release,
            uid,
            connection_bound,
            project,
        };
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .leases
            .insert(
                id,
                Lease {
                    view: view.clone(),
                    expires: Instant::now() + ttl,
                },
            );
        view
    }

    pub fn renew_for(&self, id: &str, project: &str) -> Option<LeaseView> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let lease = state.leases.get_mut(id)?;
        if lease.view.project != project {
            return None;
        }
        let ttl = Duration::from_millis(lease.view.ttl_ms);
        lease.expires = Instant::now() + ttl;
        lease.view.expires_at = (Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default())
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        Some(lease.view.clone())
    }

    pub fn release(&self, id: &str) -> Option<LeaseView> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .leases
            .remove(id)
            .map(|lease| lease.view)
    }

    pub fn release_for(&self, id: &str, project: &str) -> Option<LeaseView> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state
            .leases
            .get(id)
            .is_none_or(|lease| lease.view.project != project)
        {
            return None;
        }
        state.leases.remove(id).map(|lease| lease.view)
    }

    #[cfg(test)]
    pub fn list(&self) -> Vec<LeaseView> {
        self.list_for(crate::project::current().as_str())
    }

    pub fn list_for(&self, project: &str) -> Vec<LeaseView> {
        let now = Instant::now();
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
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
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let expired = state
            .leases
            .iter()
            .filter(|(_, lease)| !lease.view.connection_bound && lease.expires <= now)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        expired
            .into_iter()
            .filter_map(|id| state.leases.remove(&id).map(|lease| lease.view))
            .collect()
    }

    pub fn blocking_workspace_name_in(&self, project: &str, workspace: &str) -> Option<LeaseView> {
        let now = Instant::now();
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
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
        let now = Instant::now();
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state
            .leases
            .values()
            .filter(|lease| {
                lease.view.project == project
                    && (lease.view.connection_bound || lease.expires > now)
            })
            .find(|lease| match workspace {
                Some(workspace) => {
                    lease.view.target.workspace.as_deref() == Some(workspace)
                        && lease.view.target.sandbox.as_deref() == sandbox
                }
                None => {
                    lease.view.target.sandbox.as_deref() == sandbox
                        && lease.view.target.workspace.is_none()
                }
            })
            .map(|lease| lease.view.clone())
    }
}

#[cfg(test)]
#[path = "../../tests/src/daemon/lease_manager.rs"]
mod tests;
