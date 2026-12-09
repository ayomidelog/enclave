//! Per-project fair request queues for the worker pools.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Condvar, Mutex};

#[derive(Debug)]
pub(super) struct RequestJob {
    pub(super) stream: UnixStream,
    pub(super) workspace_key: Option<String>,
    pub(super) project: String,
    pub(super) peer_uid: Option<u32>,
    pub(super) connection: u64,
}

#[derive(Debug)]
pub(super) enum QueueError {
    Full(RequestJob),
    Closed,
}

#[derive(Default)]
struct QueueState {
    /// Ready jobs grouped by project. `order` holds the projects with ready
    /// work, in round-robin order.
    projects: BTreeMap<String, VecDeque<RequestJob>>,
    order: VecDeque<String>,
    /// Jobs waiting because their project already has its share in flight.
    project_pending: HashMap<String, VecDeque<RequestJob>>,
    /// Exec jobs for a workspace that is already at its share.
    pending: HashMap<String, VecDeque<RequestJob>>,
    pending_count: usize,
    in_flight: HashMap<String, usize>,
    in_flight_projects: HashMap<String, usize>,
    queued: usize,
    closed: bool,
}

pub(super) struct FairQueue {
    class: &'static str,
    capacity: usize,
    per_workspace: Option<usize>,
    per_project: Option<usize>,
    state: Mutex<QueueState>,
    ready: Condvar,
}

impl FairQueue {
    pub(super) fn new(
        class: &'static str,
        capacity: usize,
        per_workspace: Option<usize>,
        per_project: Option<usize>,
    ) -> Self {
        Self {
            class,
            capacity,
            per_workspace,
            per_project,
            state: Mutex::new(QueueState::default()),
            ready: Condvar::new(),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(super) fn class(&self) -> &'static str {
        self.class
    }

    pub(super) fn enqueue(&self, job: RequestJob) -> Result<(), QueueError> {
        let project = job.project.clone();
        let mut state = self.lock();
        let dropped = discard_disconnected(&mut state, self.class);
        crate::metrics::queue_removed(self.class, dropped);
        if dropped > 0 {
            promote_all(&mut state, self.per_project, self.per_workspace);
        }
        if state.closed {
            return Err(QueueError::Closed);
        }
        if state.queued >= self.capacity {
            return Err(QueueError::Full(job));
        }
        let project_blocked = self.per_project.is_some_and(|limit| {
            state
                .in_flight_projects
                .get(&job.project)
                .copied()
                .unwrap_or(0)
                >= limit
        });
        let workspace_blocked = job.workspace_key.as_deref().is_some_and(|key| {
            self.per_workspace
                .is_some_and(|limit| state.in_flight.get(key).copied().unwrap_or(0) >= limit)
                || state
                    .pending
                    .get(key)
                    .is_some_and(|pending| !pending.is_empty())
        });
        if project_blocked {
            state
                .project_pending
                .entry(job.project.clone())
                .or_default()
                .push_back(job);
            state.pending_count += 1;
        } else if workspace_blocked {
            let key = job.workspace_key.clone().unwrap_or_default();
            state.pending.entry(key).or_default().push_back(job);
            state.pending_count += 1;
        } else {
            reserve(&mut state, &job);
            push_ready(&mut state, job);
        }
        state.queued += 1;
        drop(state);
        crate::metrics::project_queue_enqueued(&project, self.class);
        self.ready.notify_all();
        Ok(())
    }

    pub(super) fn next(&self) -> Option<RequestJob> {
        let mut state = self.lock();
        loop {
            if state.closed {
                return None;
            }
            if let Some(job) = pop_ready(&mut state) {
                state.queued = state.queued.saturating_sub(1);
                crate::metrics::project_queue_dequeued(&job.project, self.class);
                return Some(job);
            }
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    pub(super) fn finish(&self, project: &str, workspace_key: Option<&str>) {
        let mut state = self.lock();
        let dropped = discard_disconnected(&mut state, self.class);
        crate::metrics::queue_removed(self.class, dropped);
        decrement(&mut state.in_flight_projects, project);
        if let Some(key) = workspace_key {
            decrement(&mut state.in_flight, key);
        }
        promote(&mut state, self.per_project, self.per_workspace, project);
        if let Some(key) = workspace_key {
            promote_workspace(&mut state, self.per_project, self.per_workspace, key);
        }
        if dropped > 0 {
            promote_all(&mut state, self.per_project, self.per_workspace);
        }
        drop(state);
        self.ready.notify_all();
    }

    pub(super) fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        let removed = state.queued;
        // Per-project queued counts by map key (no per-job scan): ready and
        // project-pending queues are keyed by project; workspace-pending
        // jobs count by their own project field.
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for (project, queue) in &state.projects {
            *counts.entry(project.clone()).or_insert(0) += queue.len();
        }
        for (project, queue) in &state.project_pending {
            *counts.entry(project.clone()).or_insert(0) += queue.len();
        }
        for queue in state.pending.values() {
            for job in queue {
                *counts.entry(job.project.clone()).or_insert(0) += 1;
            }
        }
        for (project, count) in counts {
            crate::metrics::project_queue_removed(&project, self.class, count);
        }
        state.projects.clear();
        state.order.clear();
        state.project_pending.clear();
        state.pending.clear();
        state.pending_count = 0;
        state.in_flight.clear();
        state.in_flight_projects.clear();
        state.queued = 0;
        crate::metrics::queue_removed(self.class, removed);
        drop(state);
        self.ready.notify_all();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }
}

fn push_ready(state: &mut QueueState, job: RequestJob) {
    let project = job.project.clone();
    let queue = state.projects.entry(project.clone()).or_default();
    if queue.is_empty() && !state.order.contains(&project) {
        state.order.push_back(project);
    }
    queue.push_back(job);
}

fn pop_ready(state: &mut QueueState) -> Option<RequestJob> {
    while let Some(project) = state.order.pop_front() {
        let Some(queue) = state.projects.get_mut(&project) else {
            continue;
        };
        let Some(job) = queue.pop_front() else {
            state.projects.remove(&project);
            continue;
        };
        if queue.is_empty() {
            state.projects.remove(&project);
        } else {
            state.order.push_back(project);
        }
        return Some(job);
    }
    None
}

/// Drop queued requests whose clients have gone away.
fn discard_disconnected(state: &mut QueueState, class: &'static str) -> usize {
    let before = state.queued;
    // Count drops per project as they happen instead of scanning every
    // queued job twice to diff project_counts snapshots (which also cloned
    // every job's project string on every enqueue/finish).
    let mut dropped_projects: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let note_drop = |dropped_projects: &mut std::collections::BTreeMap<String, usize>,
                     project: &str| {
        *dropped_projects.entry(project.to_string()).or_insert(0) += 1;
    };
    for queue in state.projects.values_mut() {
        let mut kept = VecDeque::new();
        while let Some(job) = queue.pop_front() {
            if client_disconnected(&job.stream) {
                note_drop(&mut dropped_projects, &job.project);
                decrement(&mut state.in_flight_projects, &job.project);
                if let Some(key) = job.workspace_key.as_deref() {
                    decrement(&mut state.in_flight, key);
                }
            } else {
                kept.push_back(job);
            }
        }
        *queue = kept;
    }
    state.projects.retain(|_, queue| !queue.is_empty());
    state
        .order
        .retain(|project| state.projects.contains_key(project));
    for (project, pending) in state.project_pending.iter_mut() {
        let before_len = pending.len();
        pending.retain(|job| !client_disconnected(&job.stream));
        let dropped = before_len - pending.len();
        if dropped > 0 {
            *dropped_projects.entry(project.clone()).or_insert(0) += dropped;
        }
    }
    state
        .project_pending
        .retain(|_, pending| !pending.is_empty());
    for pending in state.pending.values_mut() {
        let mut kept = VecDeque::new();
        while let Some(job) = pending.pop_front() {
            if client_disconnected(&job.stream) {
                note_drop(&mut dropped_projects, &job.project);
            } else {
                kept.push_back(job);
            }
        }
        *pending = kept;
    }
    state.pending.retain(|_, pending| !pending.is_empty());
    state.pending_count = state
        .project_pending
        .values()
        .map(VecDeque::len)
        .sum::<usize>()
        + state.pending.values().map(VecDeque::len).sum::<usize>();
    let queued = state.projects.values().map(VecDeque::len).sum::<usize>() + state.pending_count;
    state.queued = queued;
    for (project, count) in dropped_projects {
        crate::metrics::project_queue_removed(&project, class, count);
    }
    before - queued
}

fn reserve(state: &mut QueueState, job: &RequestJob) {
    *state
        .in_flight_projects
        .entry(job.project.clone())
        .or_insert(0) += 1;
    if let Some(key) = job.workspace_key.as_deref() {
        *state.in_flight.entry(key.to_string()).or_insert(0) += 1;
    }
}

fn decrement(counts: &mut HashMap<String, usize>, key: &str) {
    if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(key);
        }
    }
}

fn project_has_room(state: &QueueState, limit: Option<usize>, project: &str) -> bool {
    limit.is_none_or(|limit| state.in_flight_projects.get(project).copied().unwrap_or(0) < limit)
}

fn workspace_has_room(state: &QueueState, limit: Option<usize>, key: &str) -> bool {
    limit.is_none_or(|limit| state.in_flight.get(key).copied().unwrap_or(0) < limit)
}

fn promote(
    state: &mut QueueState,
    project_limit: Option<usize>,
    workspace_limit: Option<usize>,
    project: &str,
) {
    loop {
        if !project_has_room(state, project_limit, project) {
            break;
        }
        let Some(job) = state
            .project_pending
            .get_mut(project)
            .and_then(VecDeque::pop_front)
        else {
            break;
        };
        state.pending_count = state.pending_count.saturating_sub(1);
        if state
            .project_pending
            .get(project)
            .is_some_and(VecDeque::is_empty)
        {
            state.project_pending.remove(project);
        }
        if let Some(key) = job.workspace_key.clone() {
            if !workspace_has_room(state, workspace_limit, &key)
                || state
                    .pending
                    .get(&key)
                    .is_some_and(|pending| !pending.is_empty())
            {
                state.pending.entry(key).or_default().push_back(job);
                state.pending_count += 1;
                continue;
            }
        }
        reserve(state, &job);
        push_ready(state, job);
    }
}

fn promote_all(
    state: &mut QueueState,
    project_limit: Option<usize>,
    workspace_limit: Option<usize>,
) {
    let projects = state.project_pending.keys().cloned().collect::<Vec<_>>();
    for project in projects {
        promote(state, project_limit, workspace_limit, &project);
    }
    let workspaces = state.pending.keys().cloned().collect::<Vec<_>>();
    for workspace in workspaces {
        promote_workspace(state, project_limit, workspace_limit, &workspace);
    }
}

fn promote_workspace(
    state: &mut QueueState,
    project_limit: Option<usize>,
    workspace_limit: Option<usize>,
    key: &str,
) {
    // Loop while the workspace has room: promoting a single job per call
    // left freed capacity idle until the next finish/enqueue certified it
    // when ENCLAVE_EXEC_PER_WORKSPACE > 1.
    loop {
        if !workspace_has_room(state, workspace_limit, key) {
            return;
        }
        let Some(job) = state.pending.get_mut(key).and_then(VecDeque::pop_front) else {
            return;
        };
        state.pending_count = state.pending_count.saturating_sub(1);
        if state.pending.get(key).is_some_and(VecDeque::is_empty) {
            state.pending.remove(key);
        }
        if !project_has_room(state, project_limit, &job.project) {
            state
                .project_pending
                .entry(job.project.clone())
                .or_default()
                .push_back(job);
            state.pending_count += 1;
            return;
        }
        reserve(state, &job);
        push_ready(state, job);
    }
}

fn client_disconnected(stream: &UnixStream) -> bool {
    let mut descriptor = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN | libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut descriptor, 1, 0) };
    if ready <= 0 {
        return false;
    }
    if descriptor.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
    {
        return true;
    }
    if descriptor.revents & libc::POLLIN == 0 {
        return false;
    }
    let mut byte = 0_u8;
    let read = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    read == 0
}

/// Reject a request with an HTTP error envelope.
pub(super) fn reject_busy(
    mut stream: UnixStream,
    class: super::request::RequestClass,
    capacity: usize,
) {
    let error = enclave_protocol::ApiError::new(
        enclave_protocol::ErrorCode::QueueFull,
        format!("daemon {class:?} queue is full ({capacity} pending); retry the request"),
    );
    let status = error.status();
    let body = serde_json::to_vec(&enclave_protocol::Envelope::<serde_json::Value>::failure(
        uuid::Uuid::new_v4().to_string(),
        error,
    ))
    .unwrap_or_else(|_| b"{}".to_vec());
    let response = enclave_protocol::http::HttpResponse::json(status, body);
    let _ = response.write_to(&mut stream);
    let _ = stream.flush();
}
