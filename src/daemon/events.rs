use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use enclave_protocol::{Event, EventType};
use serde_json::Value;

const EVENT_BUFFER_LIMIT: usize = 10_000;
const EVENT_LOG_NAME: &str = "events.jsonl";

struct State {
    events: VecDeque<Event>,
    next_seq: u64,
}

pub(crate) struct EventBroker {
    state: Mutex<State>,
    ready: Condvar,
    log: Option<PathBuf>,
    persisted: Mutex<u64>,
}

pub(crate) struct Batch {
    pub events: Vec<Event>,
    pub gap_from: Option<u64>,
}

impl EventBroker {
    #[cfg(test)]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                events: VecDeque::new(),
                next_seq: 1,
            }),
            ready: Condvar::new(),
            log: None,
            persisted: Mutex::new(0),
        })
    }

    pub(crate) fn open(state_dir: &Path) -> Arc<Self> {
        let log = state_dir.join(EVENT_LOG_NAME);
        let mut kept = replay(&log);
        if kept.len() > EVENT_BUFFER_LIMIT {
            kept.drain(..kept.len() - EVENT_BUFFER_LIMIT);
            if let Err(error) = rewrite(&log, &kept) {
                tracing::warn!("failed to trim the event log: {error:#}");
            }
        }
        let next_seq = kept
            .back()
            .map(|event| event.seq.saturating_add(1))
            .unwrap_or(1);
        let persisted = kept.len() as u64;
        Arc::new(Self {
            state: Mutex::new(State {
                events: kept,
                next_seq,
            }),
            ready: Condvar::new(),
            log: Some(log),
            persisted: Mutex::new(persisted),
        })
    }

    pub(crate) fn publish(
        &self,
        event_type: EventType,
        sandbox: Option<String>,
        workspace: Option<String>,
        operation_id: Option<String>,
        data: Value,
    ) {
        self.publish_in(
            &crate::project::current(),
            event_type,
            sandbox,
            workspace,
            operation_id,
            data,
        );
    }

    pub(crate) fn publish_in(
        &self,
        project: &str,
        event_type: EventType,
        sandbox: Option<String>,
        workspace: Option<String>,
        operation_id: Option<String>,
        data: Value,
    ) {
        // The persisted lock serializes log appends in seq order; the state
        // lock is released before any file IO so readers (latest_seq, wait
        // snapshots) are not blocked behind append/trim writes.
        let mut persisted = self
            .persisted
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let (event, trim_to) = {
            let mut state = self.lock();
            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            let event = Event {
                seq,
                event_type,
                at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                project: project.to_string(),
                sandbox,
                workspace,
                operation_id,
                data,
            };
            state.events.push_back(event.clone());
            while state.events.len() > EVENT_BUFFER_LIMIT {
                state.events.pop_front();
            }
            let trim_to =
                (*persisted + 1 > 2 * EVENT_BUFFER_LIMIT as u64).then(|| state.events.clone());
            (event, trim_to)
        };
        if let Some(log) = &self.log {
            match append(log, &event) {
                Ok(()) => {
                    *persisted += 1;
                    if let Some(events) = &trim_to {
                        match rewrite(log, events) {
                            Ok(()) => *persisted = events.len() as u64,
                            Err(error) => {
                                tracing::warn!("failed to trim the event log: {error:#}");
                            }
                        }
                    }
                }
                Err(error) => tracing::warn!("failed to append to the event log: {error:#}"),
            }
        }
        drop(persisted);
        crate::plugin::sink::event(&event);
        self.ready.notify_all();
    }

    pub(crate) fn latest_seq(&self) -> u64 {
        let state = self.lock();
        state.next_seq.saturating_sub(1)
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().events.len()
    }

    pub(crate) fn wait_after(&self, since: u64, timeout: Duration) -> Batch {
        let mut state = self.lock();
        if !has_newer(&state, since) {
            state = self
                .ready
                .wait_timeout(state, timeout)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
        snapshot(&state, since)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }
}

fn has_newer(state: &State, since: u64) -> bool {
    state.events.back().is_some_and(|event| event.seq > since)
}

fn snapshot(state: &State, since: u64) -> Batch {
    let oldest = state.events.front().map(|event| event.seq);
    let gap_from = oldest.filter(|oldest| since != 0 && since.saturating_add(1) < *oldest);
    Batch {
        events: state
            .events
            .iter()
            .filter(|event| event.seq > since)
            .cloned()
            .collect(),
        gap_from,
    }
}

fn replay(log: &Path) -> VecDeque<Event> {
    let file = match std::fs::File::open(log) {
        Ok(file) => file,
        Err(_) => return VecDeque::new(),
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str::<Event>(&line).ok())
        .collect()
}

fn append(log: &Path, event: &Event) -> anyhow::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(log)?;
    writeln!(file, "{}", serde_json::to_string(event)?)?;
    file.flush()?;
    Ok(())
}

fn rewrite(log: &Path, events: &VecDeque<Event>) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log)?;
    for event in events {
        writeln!(file, "{}", serde_json::to_string(event)?)?;
    }
    file.flush()?;
    Ok(())
}

pub(crate) fn operation_started(
    broker: &EventBroker,
    operation_id: &str,
    kind: &str,
    sandbox: Option<&str>,
    workspace: Option<&str>,
) {
    broker.publish(
        EventType::OperationStarted,
        sandbox.map(str::to_string),
        workspace.map(str::to_string),
        Some(operation_id.to_string()),
        serde_json::json!({ "kind": kind }),
    );
}

pub(crate) fn operation_phase(
    broker: &EventBroker,
    operation_id: &str,
    kind: &str,
    sandbox: Option<&str>,
    workspace: Option<&str>,
    phase: &str,
) {
    broker.publish(
        EventType::OperationPhase,
        sandbox.map(str::to_string),
        workspace.map(str::to_string),
        Some(operation_id.to_string()),
        serde_json::json!({ "kind": kind, "phase": phase }),
    );
}

pub(crate) fn operation_finished(
    broker: &EventBroker,
    operation_id: &str,
    kind: &str,
    sandbox: Option<&str>,
    workspace: Option<&str>,
    success: bool,
    error: Option<&str>,
) {
    broker.publish(
        EventType::OperationFinished,
        sandbox.map(str::to_string),
        workspace.map(str::to_string),
        Some(operation_id.to_string()),
        serde_json::json!({
            "kind": kind,
            "state": if success { "succeeded" } else { "failed" },
            "error": error,
        }),
    );
}

pub(crate) fn resource_limit_hit(
    broker: &EventBroker,
    sandbox: Option<&str>,
    workspace: Option<&str>,
    operation_id: Option<&str>,
    data: Value,
) {
    broker.publish(
        EventType::ResourceLimitHit,
        sandbox.map(str::to_string),
        workspace.map(str::to_string),
        operation_id.map(str::to_string),
        data,
    );
}

pub(crate) fn state_changed(
    broker: &EventBroker,
    sandbox: Option<&str>,
    workspace: Option<&str>,
    operation_id: &str,
    previous: &str,
    current: &str,
) {
    let event_type = if workspace.is_some() {
        EventType::WorkspaceStateChanged
    } else {
        EventType::SandboxStateChanged
    };
    broker.publish(
        event_type,
        sandbox.map(str::to_string),
        workspace.map(str::to_string),
        Some(operation_id.to_string()),
        serde_json::json!({ "from": previous, "to": current }),
    );
}

#[cfg(test)]
#[path = "../../tests/src/daemon/events.rs"]
mod tests;
