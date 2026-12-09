use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) struct RateLimiter {
    window: Duration,
    max_requests: usize,
    per_uid: Mutex<HashMap<(u32, String), RateLimitState>>,
    global: Mutex<RateLimitState>,
    global_max_requests: usize,
}

#[derive(Debug, Clone)]
struct RateLimitState {
    window_started: Instant,
    count: usize,
}

impl RateLimiter {
    #[cfg(test)]
    pub(crate) fn new(window: Duration, max_requests: usize) -> Self {
        Self::with_global_limit(window, max_requests, max_requests * 10)
    }

    pub(crate) fn with_global_limit(
        window: Duration,
        max_requests: usize,
        global_max_requests: usize,
    ) -> Self {
        Self {
            window,
            max_requests,
            per_uid: Mutex::new(HashMap::new()),
            global: Mutex::new(RateLimitState {
                window_started: Instant::now(),
                count: 0,
            }),
            global_max_requests,
        }
    }

    /// Admit one request iff both budgets have room, consuming from both or
    /// neither. Consumption is tentative per-uid first with rollback when
    /// the global budget is full: peeking both under separate locks let
    /// concurrent same-uid requests all pass and exceed max_requests.
    /// Checking (and consuming) global first let per-uid-rejected
    /// requests burn the shared global budget, so one abusive uid could
    /// drain it for everyone.
    /// Budgets are per (uid, project): the project is the tenancy unit
    /// everywhere else (quotas, policy scope), so one project's flood must
    /// not spend another project's budget when both arrive under one uid
    /// (root-run tooling). A uid can still multiply its allowance by
    /// creating projects, which is why the shared global cap stays.
    pub(crate) fn allow(&self, uid: u32, project: &str) -> bool {
        if !self.try_consume_per_uid(uid, project) {
            return false;
        }
        if !self.try_consume_global() {
            self.rollback_per_uid(uid, project);
            return false;
        }
        true
    }

    fn try_consume_per_uid(&self, uid: u32, project: &str) -> bool {
        let now = Instant::now();
        let mut map = self.lock_per_uid();
        // Bound growth: prune expired zero-count entries once the map is
        // large, instead of retaining every uid ever seen forever.
        if map.len() > 1024 {
            map.retain(|_, entry| {
                entry.count > 0 || now.duration_since(entry.window_started) < self.window
            });
        }
        let entry = map
            .entry((uid, project.to_string()))
            .or_insert_with(|| RateLimitState {
                window_started: now,
                count: 0,
            });
        if now.duration_since(entry.window_started) >= self.window {
            entry.window_started = now;
            entry.count = 0;
        }
        if entry.count >= self.max_requests {
            return false;
        }
        entry.count += 1;
        true
    }

    fn rollback_per_uid(&self, uid: u32, project: &str) {
        let mut map = self.lock_per_uid();
        if let Some(entry) = map.get_mut(&(uid, project.to_string())) {
            entry.count = entry.count.saturating_sub(1);
        }
    }

    fn try_consume_global(&self) -> bool {
        let now = Instant::now();
        let mut state = self.lock_global();
        if now.duration_since(state.window_started) >= self.window {
            state.window_started = now;
            state.count = 0;
        }
        if state.count >= self.global_max_requests {
            return false;
        }
        state.count += 1;
        true
    }

    fn lock_global(&self) -> std::sync::MutexGuard<'_, RateLimitState> {
        match self.global.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                tracing::warn!("global rate limiter mutex was poisoned; recovering state");
                poisoned.into_inner()
            }
        }
    }

    fn lock_per_uid(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<(u32, String), RateLimitState>> {
        match self.per_uid.lock() {
            Ok(map) => map,
            Err(poisoned) => {
                tracing::warn!("per-uid rate limiter mutex was poisoned; recovering state");
                poisoned.into_inner()
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/src/daemon/rate_limiter.rs"]
mod tests;
