//! The shared services a daemon request handler needs.
//!
//! These are created once in `run_daemon` and handed to every worker. Bundling
//! them keeps the worker and dispatch signatures stable as services are added,
//! and makes it explicit which state a request handler is allowed to touch.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use super::active_operations::ActiveOperations;
use super::leases::LifecycleLeases;
use super::rate_limiter::RateLimiter;
use crate::network::publish::PortPublisher;

#[derive(Clone)]
pub(crate) struct DaemonServices {
    pub(crate) rate_limiter: Arc<RateLimiter>,
    pub(crate) port_publisher: Arc<PortPublisher>,
    pub(crate) leases: Arc<LifecycleLeases>,
    pub(crate) lease_manager: Arc<super::lease_manager::LeaseManager>,
    /// Lifecycle operations in flight, so shutdown can report what it
    /// interrupted instead of exiting silently.
    pub(crate) active_operations: Arc<ActiveOperations>,
    pub(crate) activity: Arc<crate::workspace::ActivityService>,
    pub(crate) policy: Arc<super::policy::IdlePolicy>,
    pub(crate) events: Arc<super::events::EventBroker>,
    pub(crate) audit: Arc<crate::audit::AuditLog>,
    pub(crate) resource_limits: Arc<super::resource_limits::ResourceLimitTracker>,
    pub(crate) fqdn_cache: Arc<crate::network::fqdn::FqdnCache>,
    pub(crate) projects: Arc<crate::project::ProjectCatalog>,
    pub(crate) draining: Arc<AtomicBool>,
    pub(crate) started_at: Instant,
    pub(crate) reconciler: Arc<super::reconciler::ReconcileState>,
    pub(crate) startup_report: super::reconciler::StartupReport,
}
