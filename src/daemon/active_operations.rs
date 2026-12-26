//! The lifecycle operations a daemon is running right now.
//!
//! Shutdown has to answer two questions: is anything still running, and if so,
//! which operations will need repair when the daemon comes back. The journals
//! answer the second question durably, but nothing answered the first, so a
//! shutdown either waited silently or gave no clue about what it interrupted.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// One lifecycle operation in flight.
#[derive(Debug, Clone)]
pub(crate) struct ActiveOperation {
    pub(crate) id: String,
    pub(crate) action: String,
    pub(crate) target: String,
    pub(crate) project: String,
    pub(crate) actor_uid: u32,
    /// A framed stream (exec, logs, files) rather than a lifecycle mutation.
    /// Streams register here so an operator can see and cancel them, but
    /// their lifetime is their command's, so they never count as work that
    /// other daemon machinery has to wait for.
    stream: bool,
    started: Instant,
    pub(crate) started_at: String,
    cancel: Arc<AtomicBool>,
}

impl ActiveOperation {
    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Whether this is a framed stream rather than a lifecycle mutation.
    pub(crate) fn is_stream(&self) -> bool {
        self.stream
    }

    /// Whether cancellation was requested for this operation.
    pub(crate) fn cancel_requested(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Render the operation for a status or health response.
    pub(crate) fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "operation_id": self.id,
            "action": self.action,
            "target": self.target,
            "project": self.project,
            "actor_uid": self.actor_uid,
            "stream": self.stream,
            "elapsed_secs": self.elapsed().as_secs(),
        })
    }
}

#[derive(Default)]
pub(crate) struct ActiveOperations {
    // One entry per begin() call, keyed by operation id: duplicate ids
    // (caller-supplied, or a double-begin) each keep their own cancel
    // token instead of silently overwriting the first registration.
    state: Mutex<BTreeMap<String, Vec<ActiveOperation>>>,
    idle: Condvar,
}

impl ActiveOperations {
    /// Record an operation as running until the returned guard is dropped.
    pub(crate) fn begin(
        self: &Arc<Self>,
        id: &str,
        action: &str,
        target: &str,
        project: &str,
        actor_uid: u32,
        stream: bool,
    ) -> ActiveOperationGuard {
        let cancel = Arc::new(AtomicBool::new(false));
        let operation = ActiveOperation {
            id: id.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            project: project.to_string(),
            actor_uid,
            stream,
            started: Instant::now(),
            started_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            cancel: Arc::clone(&cancel),
        };
        self.lock()
            .entry(operation.id.clone())
            .or_default()
            .push(operation);
        ActiveOperationGuard {
            active: Arc::clone(self),
            id: id.to_string(),
            cancel,
        }
    }

    /// Ask an in-flight operation to stop at its next cancellation point.
    pub(crate) fn request_cancel(&self, id: &str) -> bool {
        let state = self.lock();
        match state.get(id) {
            Some(operations) => {
                for operation in operations {
                    operation.cancel.store(true, Ordering::SeqCst);
                }
                true
            }
            None => false,
        }
    }

    /// One operation, when it is still running (the latest registration
    /// when an id was begun more than once).
    pub(crate) fn get(&self, id: &str) -> Option<ActiveOperation> {
        self.lock()
            .get(id)
            .and_then(|operations| operations.last())
            .cloned()
    }

    /// Sleep until `id` leaves the registry or `timeout` lapses.
    /// Completion wakes the waiter at once instead of on the next
    /// poll slice; ids that never register resolve through the
    /// caller's own re-check when the slice lapses.
    pub(crate) fn wait_for_removal(&self, id: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut state = self.lock();
        while state.contains_key(id) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            let (next, _) = self
                .idle
                .wait_timeout(state, remaining)
                .unwrap_or_else(|error| error.into_inner());
            state = next;
        }
    }

    /// Whether any lifecycle (non-stream) operation is running now.
    ///
    /// This is the reconciler's gate: repair must not fight a lifecycle
    /// mutation, but a framed exec stream can legitimately run for hours,
    /// so counting it here starved reconciliation indefinitely while a
    /// stream was attached — the lag the health report then showed as a
    /// wedge. Streams hold no lifecycle lease, and the reconciler's own
    /// global lease remains the real exclusion during a repair run.
    pub(crate) fn lifecycle_in_flight(&self) -> bool {
        self.lock()
            .values()
            .flat_map(|operations| operations.iter())
            .any(|operation| !operation.stream)
    }

    /// The operations running now.
    pub(crate) fn in_flight(&self) -> Vec<ActiveOperation> {
        self.lock()
            .values()
            .flat_map(|operations| operations.iter().cloned())
            .collect()
    }

    /// Wait up to the grace period for every operation to finish, then report
    /// whatever is still running.
    pub(crate) fn wait_for_drain(&self, grace: Duration) -> Vec<ActiveOperation> {
        let deadline = Instant::now() + grace;
        let mut state = self.lock();
        while !state.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (next, _) = self
                .idle
                .wait_timeout(state, remaining)
                .unwrap_or_else(|error| error.into_inner());
            state = next;
        }
        state
            .values()
            .flat_map(|operations| operations.iter().cloned())
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<ActiveOperation>>> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }
}

/// Removes its operation from the registry when the request finishes.
pub(crate) struct ActiveOperationGuard {
    active: Arc<ActiveOperations>,
    id: String,
    cancel: Arc<AtomicBool>,
}

impl ActiveOperationGuard {
    pub(crate) fn cancellation_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }
}

impl Drop for ActiveOperationGuard {
    fn drop(&mut self) {
        let mut state = self.active.lock();
        // Remove only this guard's own registration: with duplicate ids,
        // dropping one guard must not unregister the other's token.
        if let Some(operations) = state.get_mut(&self.id) {
            operations.retain(|operation| !Arc::ptr_eq(&operation.cancel, &self.cancel));
            if operations.is_empty() {
                let _ = state.remove(&self.id);
            }
        }
        drop(state);
        self.active.idle.notify_all();
    }
}

#[cfg(test)]
#[path = "../../tests/src/daemon/active_operations.rs"]
mod tests;
