use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::error::ErrorCode;

use super::manifest::{PluginMode, PluginView};
use super::process::LongLivedProcess;

const BASE_BACKOFF: Duration = Duration::from_millis(200);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

pub(crate) struct Supervisor {
    processes: Mutex<BTreeMap<String, Arc<Mutex<ProcessState>>>>,
    closed: AtomicBool,
}

struct ProcessState {
    process: Option<LongLivedProcess>,
    identity: String,
    failures: u32,
    retry_after: Instant,
}

impl Default for ProcessState {
    fn default() -> Self {
        Self {
            process: None,
            identity: String::new(),
            failures: 0,
            retry_after: Instant::now(),
        }
    }
}

impl Supervisor {
    pub(crate) fn call(
        &self,
        state_dir: &Path,
        plugin: &PluginView,
        request: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        if plugin.mode != PluginMode::LongLived {
            bail!("plugin {} is not long-lived", plugin.name);
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(crate::error::coded(
                ErrorCode::PluginUnavailable,
                format!("plugin {} is shutting down", plugin.name),
            ));
        }
        let identity = plugin_identity(plugin);
        let state = {
            let mut processes = self
                .processes
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            Arc::clone(
                processes
                    .entry(plugin.path.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(ProcessState::default()))),
            )
        };
        let mut state = state.lock().unwrap_or_else(|error| error.into_inner());
        if state.identity != identity {
            state.process = None;
            state.identity = identity;
            state.failures = 0;
            state.retry_after = Instant::now();
        }
        if let Some(process) = state.process.as_mut() {
            if process.exited()? {
                state.process = None;
                state.record_failure();
            }
        }
        if state.process.is_none() {
            let now = Instant::now();
            if now < state.retry_after {
                let wait = state.retry_after.duration_since(now).as_millis();
                return Err(crate::error::coded(
                    ErrorCode::PluginUnavailable,
                    format!(
                        "plugin {} is restarting after a failure; retry in {wait}ms",
                        plugin.name
                    ),
                ));
            }
            match LongLivedProcess::spawn(state_dir, plugin) {
                Ok(process) => state.process = Some(process),
                Err(error) => {
                    if crate::error::code_of(&error) == ErrorCode::Cancelled {
                        state.failures = 0;
                        state.retry_after = Instant::now();
                        return Err(error);
                    }
                    state.record_failure();
                    return Err(crate::error::coded(
                        ErrorCode::PluginUnavailable,
                        format!("plugin {} is unavailable: {error:#}", plugin.name),
                    ));
                }
            }
        }
        let process = state.process.as_mut().expect("plugin process was started");
        let method = request
            .get("method")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("hook.pre_workspace_start");
        let params = request
            .get("params")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        match process.request(
            method,
            &params,
            Duration::from_secs(plugin.timeout_secs.unwrap_or(10)),
        ) {
            Ok(response) => {
                state.failures = 0;
                state.retry_after = Instant::now();
                Ok(response)
            }
            Err(error) => {
                state.process = None;
                if crate::error::code_of(&error) == ErrorCode::Cancelled {
                    state.failures = 0;
                    state.retry_after = Instant::now();
                    return Err(error);
                }
                state.record_failure();
                let message = format!("plugin {} failed: {error:#}", plugin.name);
                let _ = super::logs::append(state_dir, &plugin.name, &message);
                Err(crate::error::coded(ErrorCode::PluginUnavailable, message))
            }
        }
    }

    pub(crate) fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let processes = self
            .processes
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for state in processes.values() {
            let Ok(mut state) = state.try_lock() else {
                continue;
            };
            if let Some(process) = state.process.as_mut() {
                process.kill();
            }
        }
    }
}

fn plugin_identity(plugin: &PluginView) -> String {
    format!(
        "{}\0{}\0{}\0{:?}\0{:?}\0{:?}",
        plugin.path, plugin.version, plugin.command, plugin.args, plugin.permissions, plugin.mode
    )
}

impl ProcessState {
    fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1).min(6);
        let shift = self.failures.saturating_sub(1).min(10);
        let backoff = BASE_BACKOFF.saturating_mul(1 << shift).min(MAX_BACKOFF);
        self.retry_after = Instant::now() + backoff;
    }
}

impl Default for Supervisor {
    fn default() -> Self {
        Self {
            processes: Mutex::new(BTreeMap::new()),
            closed: AtomicBool::new(false),
        }
    }
}

pub(crate) fn global() -> &'static Supervisor {
    static SUPERVISOR: OnceLock<Supervisor> = OnceLock::new();
    SUPERVISOR.get_or_init(Supervisor::default)
}
