use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use super::request::handle_client;
use super::DaemonConfig;

mod queue;

use queue::{reject_busy, FairQueue, QueueError, RequestJob};

const CONTROL_WORKER_COUNT: usize = 6;
const TRANSFER_WORKER_COUNT: usize = 2;
const EXEC_WORKER_COUNT: usize = 16;
const CONTROL_QUEUE_CAPACITY: usize = 128;
const TRANSFER_QUEUE_CAPACITY: usize = 8;
// A pending request is a socket and a blocked thread, so the queue is cheap and
// should absorb a burst rather than reject it. Sixty-four was too small: every
// heartbeat chat in a deployment ticks on the same boundary, and the resulting
// simultaneous workspace commands overflowed it, which surfaced to agents as
// failed tool calls. The bound still exists so a runaway caller cannot queue
// without limit.
const EXEC_QUEUE_CAPACITY: usize = 512;

pub(super) struct RequestWorkerPool {
    control_queue: Arc<FairQueue>,
    transfer_queue: Arc<FairQueue>,
    exec_queue: Arc<FairQueue>,
    workers: Vec<thread::JoinHandle<()>>,
    next_connection: AtomicU64,
}

impl RequestWorkerPool {
    pub(super) fn new(
        config: &DaemonConfig,
        shutdown: &Arc<AtomicBool>,
        services: &super::services::DaemonServices,
    ) -> Result<Self> {
        let control_count =
            crate::parallel::env_worker_count("ENCLAVE_CONTROL_WORKERS", CONTROL_WORKER_COUNT);
        let transfer_count =
            crate::parallel::env_worker_count("ENCLAVE_TRANSFER_WORKERS", TRANSFER_WORKER_COUNT);
        let exec_count =
            crate::parallel::env_worker_count("ENCLAVE_EXEC_WORKERS", EXEC_WORKER_COUNT);
        let exec_per_workspace = crate::workspace::max_concurrent_commands_per_workspace();
        let control_queue = Arc::new(FairQueue::new(
            "control",
            CONTROL_QUEUE_CAPACITY,
            None,
            Some(project_share(control_count)),
        ));
        let transfer_queue = Arc::new(FairQueue::new(
            "transfer",
            TRANSFER_QUEUE_CAPACITY,
            None,
            Some(project_share(transfer_count)),
        ));
        let exec_queue = Arc::new(FairQueue::new(
            "exec",
            EXEC_QUEUE_CAPACITY,
            exec_per_workspace,
            Some(project_share(exec_count)),
        ));
        let mut workers = Vec::with_capacity(control_count + transfer_count + exec_count);
        workers.extend(spawn_workers(
            Arc::clone(&control_queue),
            control_count,
            "control",
            config,
            shutdown,
            services,
        )?);
        workers.extend(spawn_workers(
            Arc::clone(&transfer_queue),
            transfer_count,
            "transfer",
            config,
            shutdown,
            services,
        )?);
        workers.extend(spawn_workers(
            Arc::clone(&exec_queue),
            exec_count,
            "exec",
            config,
            shutdown,
            services,
        )?);
        Ok(Self {
            control_queue,
            transfer_queue,
            exec_queue,
            workers,
            next_connection: AtomicU64::new(1),
        })
    }

    pub(super) fn submit(&self, stream: UnixStream) -> Result<()> {
        let peeked = peek_request(&stream);
        let class = peeked.class;
        let workspace_key = (class == RequestClass::Exec)
            .then_some(peeked.workspace_key)
            .flatten();
        let job = RequestJob {
            stream,
            workspace_key,
            project: peeked
                .project
                .filter(|project| !project.is_empty())
                .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string()),
            peer_uid: None,
            connection: self.next_connection.fetch_add(1, Ordering::Relaxed),
        };
        self.submit_job(job, class)
    }

    /// Submit a connection whose caller identity was established by a trusted
    /// transport, such as a client certificate.
    pub(super) fn submit_with_peer_uid(&self, stream: UnixStream, peer_uid: u32) -> Result<()> {
        let peeked = peek_request(&stream);
        let class = peeked.class;
        let workspace_key = (class == RequestClass::Exec)
            .then_some(peeked.workspace_key)
            .flatten();
        let job = RequestJob {
            stream,
            workspace_key,
            project: peeked
                .project
                .filter(|project| !project.is_empty())
                .unwrap_or_else(|| crate::project::DEFAULT_PROJECT.to_string()),
            peer_uid: Some(peer_uid),
            connection: self.next_connection.fetch_add(1, Ordering::Relaxed),
        };
        self.submit_job(job, class)
    }

    fn submit_job(&self, job: RequestJob, class: RequestClass) -> Result<()> {
        let queue = match class {
            RequestClass::Exec => &self.exec_queue,
            RequestClass::Transfer => &self.transfer_queue,
            RequestClass::Control => &self.control_queue,
        };
        crate::metrics::queue_enqueued(queue.class());
        match queue.enqueue(job) {
            Ok(()) => Ok(()),
            Err(QueueError::Full(job)) => {
                crate::metrics::queue_dequeued(queue.class());
                tracing::warn!(
                    class = ?class,
                    capacity = queue.capacity(),
                    "daemon request queue is full; rejecting the connection"
                );
                reject_busy(job.stream, class, queue.capacity());
                Ok(())
            }
            Err(QueueError::Closed) => {
                crate::metrics::queue_dequeued(queue.class());
                Err(anyhow::anyhow!("daemon {class:?} queue is closed"))
            }
        }
    }

    /// Close every queue without joining workers (the held-pool shutdown
    /// fallback: workers observe the closure/shutdown flag and exit).
    pub(super) fn close_queues(&self) {
        self.control_queue.close();
        self.transfer_queue.close();
        self.exec_queue.close();
    }

    pub(super) fn finish_within(self, grace: Duration) -> usize {
        let Self {
            control_queue,
            transfer_queue,
            exec_queue,
            workers,
            ..
        } = self;
        control_queue.close();
        transfer_queue.close();
        exec_queue.close();

        let deadline = std::time::Instant::now() + grace;
        loop {
            if workers.iter().all(|worker| worker.is_finished()) {
                break;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        crate::metrics::queue_reset();
        let mut unfinished = 0;
        for worker in workers {
            if worker.is_finished() {
                let _ = worker.join();
            } else {
                unfinished += 1;
            }
        }
        unfinished
    }
}

pub(super) fn queue_capacities() -> [(&'static str, usize); 3] {
    [
        ("control", CONTROL_QUEUE_CAPACITY),
        ("transfer", TRANSFER_QUEUE_CAPACITY),
        ("exec", EXEC_QUEUE_CAPACITY),
    ]
}

fn project_share(workers: usize) -> usize {
    (workers / 2).max(1)
}

fn spawn_workers(
    queue: Arc<FairQueue>,
    count: usize,
    class: &'static str,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &super::services::DaemonServices,
) -> Result<Vec<thread::JoinHandle<()>>> {
    let mut workers = Vec::with_capacity(count);
    for worker_id in 0..count {
        let queue = Arc::clone(&queue);
        let config = config.clone();
        let shutdown = Arc::clone(shutdown);
        let services = services.clone();
        let worker = thread::Builder::new()
            .name(format!("enclave-daemon-{class}-worker-{worker_id}"))
            .spawn(move || loop {
                let Some(job) = queue.next() else {
                    return;
                };
                crate::metrics::queue_dequeued(class);
                let workspace_key = job.workspace_key.clone();
                let project = job.project.clone();
                let outcome = run_request(|| {
                    handle_client(
                        job.stream,
                        &config,
                        &shutdown,
                        &services,
                        job.peer_uid,
                        job.connection,
                    )
                });
                queue.finish(&project, workspace_key.as_deref());
                match outcome {
                    RequestOutcome::Finished => {}
                    RequestOutcome::Failed(message) => tracing::error!(
                        worker_id,
                        class,
                        "sandbox daemon request failed: {message}"
                    ),
                    RequestOutcome::Panicked(message) => tracing::error!(
                        worker_id,
                        class,
                        "sandbox daemon request panicked: {message}"
                    ),
                }
            })
            .with_context(|| format!("failed to spawn daemon {class} worker {worker_id}"))?;
        workers.push(worker);
    }
    Ok(workers)
}

/// What one request did, once a panic cannot escape it.
mod request;

use request::{peek_request, run_request, RequestClass, RequestOutcome};

#[cfg(test)]
use request::{classify_stream, peek_workspace_key};

#[cfg(test)]
#[path = "../../../tests/src/daemon/workers.rs"]
mod tests;
