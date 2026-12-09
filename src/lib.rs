pub mod audit;
pub mod auth;
pub mod cli;
pub mod commands;
pub mod enclavefile;
pub mod fsutil;
mod hostcmd;
pub mod logging;
pub mod metrics;
pub mod policy;
pub mod project;
pub mod registry;
pub mod runtime;
pub mod sandbox;
pub mod service;
pub mod workspace;

mod client;
pub(crate) mod client_actions;
/// Wire models from private modules, re-exported for schema generation.
pub mod wire {
    pub use crate::daemon::lease_manager::{LeaseTarget, LeaseView, OnRelease};
    pub use crate::doctor::PreflightCheck;
    pub use crate::project::history::UsageBucket;
    pub use crate::sandbox::MeshLink;
    pub use crate::workspace::services::ServiceEntry;
}
mod config;
mod daemon;
mod deadlines;
mod doctor;
pub mod error;
mod network;
pub mod operation;
mod parallel;
mod paths;
mod perf;
mod pidfd;
pub mod plugin;
mod protocol;
mod resource_limits;
