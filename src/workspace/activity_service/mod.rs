//! The live half of workspace activity.
//!
//! Persisted timestamps answer when a workspace was last touched. They cannot
//! answer whether a foreground command is still running: a long command updates
//! its timestamp once and then stays busy. This service owns that second answer.
//!
//! A command lease is acquired before a request reaches the workspace and held
//! until the request returns. A background job does not hold a lease; it pins
//! its workspace only when it was started with an explicit `keep_running`
//! policy. The idle sweeper checks both, so it cannot stop a workspace out from
//! under an active caller while still allowing ordinary detached work to age out.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use anyhow::Result;
use chrono::{DateTime, Utc};

use crate::registry::{with_registry, with_registry_mut};
use crate::workspace::jobs::{self, JobMode, JobRecord, JobStatus};
use crate::workspace::session;
use crate::workspace::types::{WorkspaceMetadata, WorkspaceStatus};
use crate::workspace::{activity, processes};

mod candidates;
mod core;
mod disk;
mod leases;
mod live;
mod reconcile;

pub use candidates::{destroy_candidates, idle_candidates, running_workspaces};
pub use core::{ActivityService, CommandLease};
pub use disk::{exec_operations_from_disk, job_processes_from_disk, persist_job, workspace_key};
pub(super) use leases::ExternalLease;
pub(super) use reconcile::terminate_job;
pub use reconcile::{
    job_alive, mark_stopped_workspaces, reconcile_jobs, reconcile_jobs_for_workspaces,
    reconcile_workspace_jobs,
};

#[cfg(test)]
#[path = "../../../tests/src/workspace/activity_service.rs"]
mod tests;
