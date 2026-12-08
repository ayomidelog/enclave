use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) struct RateLimiter {
    window: Duration,
    max_requests: usize,
    per_uid: Mutex<HashMap<u32, RateLimitState>>,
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
    /// neither. Checking (and consuming) global first let per-uid-rejected
    /// requests burn the shared global budget, so one abusive uid could
    /// drain it for everyone.
    pub(crate) fn allow(&self, uid: u32) -> bool {
        if !self.peek_per_uid(uid) || !self.peek_global() {
            return false;
        }
        self.consume_per_uid(uid);
        self.consume_global();
        true
    }

    fn peek_global(&self) -> bool {
        let now = Instant::now();
        let mut state = self.lock_global();
        if now.duration_since(state.window_started) >= self.window {
            state.window_started = now;
            state.count = 0;
        }
        state.count < self.global_max_requests
    }

    fn consume_global(&self) {
        let mut state = self.lock_global();
        state.count += 1;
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

    fn peek_per_uid(&self, uid: u32) -> bool {
        let now = Instant::now();
        let mut map = self.lock_per_uid();
        let entry = map.entry(uid).or_insert_with(|| RateLimitState {
            window_started: now,
            count: 0,
        });
        if now.duration_since(entry.window_started) >= self.window {
            entry.window_started = now;
            entry.count = 0;
        }
        entry.count < self.max_requests
    }

    fn consume_per_uid(&self, uid: u32) {
        let now = Instant::now();
        let mut map = self.lock_per_uid();
        let entry = map.entry(uid).or_insert_with(|| RateLimitState {
            window_started: now,
            count: 0,
        });
        if now.duration_since(entry.window_started) >= self.window {
            entry.window_started = now;
            entry.count = 0;
        }
        entry.count += 1;
    }

    fn lock_per_uid(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<u32, RateLimitState>> {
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
