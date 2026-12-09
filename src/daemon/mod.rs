//! The sandbox daemon: its entry point, its accept loop, and its lifecycle.
//!
//! The daemon owns the configured state directory through a lock file, serves
//! HTTP/1.1 requests over a Unix socket (and, when configured, TLS), and is the
//! only process that mutates the registry or the host resources a workspace
//! owns. Each concern lives in its own module:
//!
//! - `socket` prepares and removes the socket and pid file.
//! - `request` handles one client request, including its operation id.
//! - `shutdown` owns the signals, the drain deadline, and the report.
//! - `workers` runs the bounded request worker pools.
//! - `leases` serializes overlapping lifecycle operations.
//! - `active_operations` records the operations running right now.
//! - `ports` re-establishes the published ports of a running workspace.

pub(crate) mod active_operations;
mod api;
mod dispatch;
pub(crate) mod events;
pub(crate) mod lease_manager;
mod lease_release;
pub(crate) mod leases;
mod notify;
pub(crate) mod policy;
mod ports;
mod project_scope;
mod rate_limiter;
pub(crate) mod reconciler;
mod request;
mod resource_limits;
mod services;
pub(crate) mod shutdown;
mod socket;
pub(crate) mod state_lock;
mod sweeper;
pub mod tls;
mod workers;

use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::sandbox;

use rate_limiter::RateLimiter;
use shutdown::shutdown_requested;

const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(2);
const RATE_LIMIT_MAX_REQUESTS: usize = 120;
const RATE_LIMIT_GLOBAL_MAX_REQUESTS: usize = 600;

/// Everything the daemon needs to know about where it lives.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub pid_file: PathBuf,
    pub debootstrap_binary: String,
    pub workspace_apparmor_profile: Option<String>,
    pub workspace_selinux_label: Option<String>,
    pub idle_stop_after_secs: Option<u64>,
    pub destroy_after_secs: Option<u64>,
    pub default_workspace_cpu_percent: Option<f64>,
    pub default_workspace_max_processes: Option<u64>,
    pub task_count_threshold: u64,
    pub detached_process_threshold: u64,
    pub max_running_workspaces: Option<usize>,
    pub sweep_interval_secs: u64,
    pub sweep_enabled: bool,
    pub evict_idle: bool,
    pub ephemeral: bool,
    pub socket_group: Option<String>,
    pub metrics_enabled: bool,
    pub audit_max_bytes: u64,
    pub audit_retain_files: usize,
    pub snapshot_high_water_percent: u8,
    pub allow_host_local: bool,
    pub tls: Option<tls::TlsConfig>,
}

pub fn run_daemon(config: DaemonConfig) -> Result<()> {
    if config.ephemeral {
        if config.state_dir.exists() {
            fs::remove_dir_all(&config.state_dir).with_context(|| {
                format!(
                    "failed to clear ephemeral state directory {}",
                    config.state_dir.display()
                )
            })?;
        }
        fs::create_dir_all(&config.state_dir).with_context(|| {
            format!(
                "failed to create ephemeral state directory {}",
                config.state_dir.display()
            )
        })?;
    }
    crate::workspace::configure_default_limits(
        config.default_workspace_cpu_percent,
        config.default_workspace_max_processes,
    );
    crate::workspace::configure_max_running_workspaces(config.max_running_workspaces);
    shutdown::install_signal_handlers()?;
    let _state_lock = state_lock::acquire_state_lock(&config.state_dir, &config.socket_path)?;
    // Before any worker exists, so every daemon thread is born scheduled ahead
    // of workload processes instead of competing with them on equal terms.
    crate::sandbox::cgroup::protect_daemon();
    sandbox::init_storage(&config.state_dir)?;
    // A graceful shutdown leaves the marker behind; anything else (crash,
    // SIGKILL, power loss) does not. Removing it first means a crash during
    // this boot still reads as unclean next time.
    let previous_exit_clean =
        fs::remove_file(config.state_dir.join(reconciler::SHUTDOWN_MARKER)).is_ok();
    // Resolve transitions the previous daemon left half-done. This is the one
    // place it is safe: the state lock above proved no other daemon is running
    // and this one has not served a request yet, so nothing is in flight to roll
    // back. Every later `init_storage` call is a create, which must leave a
    // concurrent start alone.
    // Never let startup reconciliation brick the daemon: a single stale
    // workspace whose cleanup fails (full disk, stuck mount) must not
    // prevent the socket from ever opening - that turns one wedged
    // workspace into a host that can no longer start Enclave at all,
    // with doctor unable to run because it needs the daemon. The repair
    // is retried on the next boot and by `doctor --repair`; serving with
    // a warning beats not serving.
    if let Err(error) = crate::sandbox::reconcile_runtime_state(&config.state_dir) {
        tracing::warn!("startup runtime-state reconciliation failed (continuing): {error:#}");
    }
    // Adopted runtimes keep their old hosts files; rebuild discovery so names
    // of siblings that died while the daemon was down stop resolving.
    if let Err(error) = crate::workspace::services::refresh_all_services(&config.state_dir) {
        tracing::warn!("failed to refresh service discovery at startup: {error:#}");
    }
    // Rebuild mesh enforcement for adopted runtimes; a restart never inherits
    // another daemon's table, and this daemon's own table may be stale.
    if let Err(error) = crate::network::mesh::reconcile(&config.state_dir) {
        tracing::warn!("failed to reconcile mesh links at startup: {error:#}");
    }
    // Live runtimes survived with their kernel state; `netd` did not.
    // Respawn and repush their policies before serving, so enforcement
    // never lapses across a daemon restart.
    crate::network::netd::repush_at_startup(&config.state_dir);
    let startup_live_jobs =
        match crate::workspace::activity_service::reconcile_jobs(&config.state_dir) {
            Ok(live) => live,
            Err(error) => {
                tracing::warn!("failed to reconcile job records at startup: {error:#}");
                Vec::new()
            }
        };
    // Every open journal record at this point belongs to a previous daemon: the
    // state lock above proved no other daemon is running, and this one has not
    // served a request yet. The reconciliation above resolved the targets it
    // could, so the records are closed here with that outcome. Without this the
    // journal keeps every interrupted operation open forever, and doctor reports
    // each one as unfinished on every run.
    let journals_closed = match crate::operation::close_unfinished_records(
        &config.state_dir,
        "interrupted by a daemon restart; the target state was reconciled at startup",
    ) {
        Ok(closed) => {
            if !closed.is_empty() {
                tracing::warn!(
                    "closed {} operation journal record(s) left open by a previous daemon: {}",
                    closed.len(),
                    closed.join(", ")
                );
            }
            closed.len()
        }
        // A journal that cannot be updated is worth reporting but not worth
        // refusing to start over: the daemon can still serve, and doctor will
        // name the records that stayed open.
        Err(error) => {
            tracing::warn!("failed to close unfinished operation records: {error:#}");
            0
        }
    };
    // The journal is one file per lifecycle operation and nothing else trims it, so
    // a host that starts and stops workspaces for months would accumulate them
    // without bound. This runs after the close above, so every record left is
    // terminal and the newest are the operations a reader is most likely to ask
    // about.
    match api::prune_idempotency(&config.state_dir) {
        Ok(0) => {}
        Ok(removed) => {
            tracing::info!("removed {removed} expired idempotency record(s) at startup");
        }
        Err(error) => tracing::warn!("failed to prune idempotency records: {error}"),
    }
    match crate::operation::prune_terminal_records(&config.state_dir) {
        Ok(0) => {}
        Ok(removed) => tracing::info!(
            "trimmed {removed} terminal operation journal record(s) beyond the retention limit"
        ),
        Err(error) => tracing::warn!("failed to trim the operation journal: {error:#}"),
    }
    // Same story for exec records: every command writes one and only this purge
    // deletes them, so without it a long-lived daemon parses its whole history
    // on every sweep. Running jobs are never purged.
    match crate::workspace::jobs::purge_terminal_beyond_retention(
        &config.state_dir,
        crate::workspace::jobs::JobRetention::from_env(),
        chrono::Utc::now(),
    ) {
        Ok(0) => {}
        Ok(removed) => {
            tracing::info!("purged {removed} finished job record(s) beyond retention at startup")
        }
        Err(error) => tracing::warn!("failed to purge finished job records: {error:#}"),
    }
    crate::policy::ensure_policy(&config.state_dir)?;
    if let Err(error) = crate::plugin::sink::init(&config.state_dir) {
        tracing::warn!("failed to start plugin sinks: {error:#}");
    }
    let activation_listener = socket::adopt_activation_listener()?;
    let activated = activation_listener.is_some();
    if activated {
        socket::ensure_parent_dirs(&config.socket_path, &config.pid_file)?;
    } else {
        socket::prepare_runtime_paths(&config.socket_path, &config.pid_file)?;
    }
    let mut services = services::DaemonServices {
        rate_limiter: Arc::new(RateLimiter::with_global_limit(
            RATE_LIMIT_WINDOW,
            RATE_LIMIT_MAX_REQUESTS,
            RATE_LIMIT_GLOBAL_MAX_REQUESTS,
        )),
        port_publisher: Arc::new(crate::network::publish::PortPublisher::new()),
        leases: Arc::new(leases::LifecycleLeases::default()),
        lease_manager: Arc::new(lease_manager::LeaseManager::open(&config.state_dir)),
        active_operations: Arc::new(active_operations::ActiveOperations::default()),
        activity: Arc::new(crate::workspace::ActivityService::new()),
        policy: Arc::new(policy::IdlePolicy {
            idle_stop_after_secs: config.idle_stop_after_secs,
            destroy_after_secs: config.destroy_after_secs,
            default_workspace_cpu_percent: config.default_workspace_cpu_percent,
            default_workspace_max_processes: config.default_workspace_max_processes,
            task_count_threshold: config.task_count_threshold,
            detached_process_threshold: config.detached_process_threshold,
            max_running_workspaces: config.max_running_workspaces,
            sweep_interval: Duration::from_secs(config.sweep_interval_secs.max(1)),
            sweep_enabled: config.sweep_enabled,
            evict_idle: config.evict_idle,
        }),
        events: events::EventBroker::open(&config.state_dir),
        audit: Arc::new(crate::audit::AuditLog::open_with(
            &config.state_dir,
            crate::audit::Rotation {
                max_bytes: config.audit_max_bytes,
                retain_files: config.audit_retain_files,
            },
        )?),
        resource_limits: Arc::new(resource_limits::ResourceLimitTracker::default()),
        fqdn_cache: Arc::new(crate::network::fqdn::FqdnCache::default()),
        projects: Arc::new(crate::project::ProjectCatalog::load(&config.state_dir)?),
        draining: Arc::new(AtomicBool::new(false)),
        started_at: std::time::Instant::now(),
        reconciler: Arc::new(reconciler::ReconcileState::default()),
        startup_report: reconciler::StartupReport {
            previous_exit_clean,
            journals_closed,
            repaired_at: None,
            repairs: None,
        },
    };
    if !previous_exit_clean && reconciler::state_has_content(&config.state_dir) {
        match reconciler::reconcile_once(&config, &services) {
            Ok(summary) => {
                let repaired_at =
                    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
                services.startup_report.repaired_at = Some(repaired_at.clone());
                services.startup_report.repairs = Some(summary.clone());
                services.events.publish(
                    enclave_protocol::EventType::StartupRepair,
                    None,
                    None,
                    None,
                    serde_json::json!({
                        "previous_exit_clean": false,
                        "repaired_at": repaired_at,
                        "repairs": summary,
                    }),
                );
            }
            Err(error) => tracing::warn!("startup repair failed: {error:#}"),
        }
    }
    services.activity.load_live_jobs_from(startup_live_jobs);
    crate::network::dns_proxy::set_event_broker(services.events.clone());
    crate::network::netd::set_event_broker(services.events.clone());
    crate::network::set_event_broker(services.events.clone());
    crate::network::set_allow_host_local(config.allow_host_local);
    let state_dir_for_ports = config.state_dir.clone();
    services
        .port_publisher
        .set_activity_callback(Arc::new(move |sandbox_id, workspace_id| {
            if let Err(error) = crate::workspace::touch_activity_registry_only(
                &state_dir_for_ports,
                sandbox_id,
                workspace_id,
                crate::workspace::ActivityKind::Request,
            ) {
                tracing::warn!(
                    sandbox = %sandbox_id,
                    workspace = %workspace_id,
                    "failed to record published-port activity: {error:#}"
                );
            }
        }));
    services.policy.validate()?;
    ports::reconcile_published_ports(&config.state_dir, &services.port_publisher, &services)?;

    let listener = match activation_listener {
        Some(listener) => listener,
        None => UnixListener::bind(&config.socket_path)
            .with_context(|| format!("failed to bind socket {}", config.socket_path.display()))?,
    };
    if !activated {
        match config.socket_group.as_deref() {
            Some(group) => socket::apply_group(&config.socket_path, group)?,
            None => fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!("failed to set mode on {}", config.socket_path.display())
                })?,
        }
    }
    crate::fsutil::verify_secure_socket(&config.socket_path)?;
    let tls_listener = match config
        .tls
        .as_ref()
        .map(|tls| tls::TlsListener::bind(&config.state_dir, tls))
        .transpose()
    {
        Ok(listener) => listener,
        Err(error) => {
            let _ = socket::cleanup_files(&config.socket_path, &config.pid_file, activated);
            return Err(error);
        }
    };
    fs::write(&config.pid_file, std::process::id().to_string())
        .with_context(|| format!("failed to write pid file {}", config.pid_file.display()))?;
    notify::ready();
    notify::spawn_watchdog();

    let shutdown = Arc::new(AtomicBool::new(false));
    // Created before the accept loop and before any worker can request a shutdown,
    // so the pipe the signal handler writes to always exists by the time it runs.
    let shutdown_wait = shutdown::install_shutdown_wait()?;
    // Always spawned: with sweeping disabled the thread still expires TTL
    // leases (and runs their on_release actions); without it, leases would
    // outlive their TTL forever and their release policy would never apply.
    let sweeper = Some(sweeper::spawn(
        config.clone(),
        services.clone(),
        Arc::clone(&shutdown),
    )?);
    // The interception CA exists from boot (created once, then
    // reused), so `netd` can issue leaves the moment a Url policy
    // applies and `network ca` works with no policy at all.
    match enclave_ca::ensure_ca(&config.state_dir) {
        Ok((cert, _)) => tracing::info!("interception CA ready at {}", cert.display()),
        Err(error) => tracing::warn!("interception CA unavailable: {error:#}"),
    }
    // Scheduled channel moves re-push their consumers, so feeds
    // take effect without a manual apply.
    let feed_state_dir = config.state_dir.clone();
    let feed_scheduler = crate::network::feeds::spawn_scheduler(
        config.state_dir.clone(),
        Arc::clone(&shutdown),
        Arc::new(move |name: &str, channel: &str| {
            crate::network::netd::reapply_list_consumers(&feed_state_dir, name, channel);
        }),
    );
    let workers = match serve(
        listener,
        tls_listener,
        &config,
        &shutdown,
        &services,
        &shutdown_wait,
    ) {
        Ok(workers) => workers,
        Err(err) => {
            tracing::error!("daemon accept loop failed: {err:#}");
            // Drain and clean up before returning the error, so a failed accept
            // loop does not leave a stale socket that looks like a live daemon.
            shutdown.store(true, Ordering::SeqCst);
            finish_shutdown(&services, None);
            crate::plugin::shutdown();
            if let Err(cleanup) =
                socket::cleanup_files(&config.socket_path, &config.pid_file, activated)
            {
                tracing::warn!("daemon cleanup failed: {cleanup:#}");
            }
            return Err(err);
        }
    };

    // A signal shutdown reaches here through the signal flag alone; bridge it
    // into the shared flag so the sweeper and workers observe it too.
    shutdown.store(true, Ordering::SeqCst);
    finish_shutdown(&services, Some(workers));
    if let Some(sweeper) = sweeper {
        // Bounded join: the sweeper checks the shutdown flag between phases,
        // but a phase in flight (snapshot create, idle stop) can run long.
        // Wait briefly for it to notice, then detach with a warning rather
        // than holding daemon shutdown hostage to the sweep.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("enclave-sweeper-join".to_string())
            .spawn(move || {
                let _ = sweeper.join();
                let _ = done_tx.send(());
            })
            .ok();
        if done_rx.recv_timeout(Duration::from_secs(2)).is_err() {
            tracing::warn!(
                "daemon shutdown detached the sweeper thread (still finishing its current phase)"
            );
        }
    }
    let _ = feed_scheduler.join();
    if config.ephemeral {
        destroy_all_for_ephemeral_shutdown(&config);
    }
    crate::plugin::shutdown();

    drop(services);
    crate::network::cleanup_host_networking();

    if let Err(err) = socket::cleanup_files(&config.socket_path, &config.pid_file, activated) {
        tracing::warn!("daemon cleanup failed: {err:#}");
    }
    if config.ephemeral {
        if let Err(error) = fs::remove_dir_all(&config.state_dir) {
            tracing::warn!(
                "failed to remove ephemeral state directory {}: {error}",
                config.state_dir.display()
            );
        }
    } else if let Err(error) = fs::write(
        config.state_dir.join(reconciler::SHUTDOWN_MARKER),
        env!("CARGO_PKG_VERSION"),
    ) {
        tracing::warn!("failed to write the clean-shutdown marker: {error:#}");
    }
    Ok(())
}

/// Destroy every sandbox so an ephemeral shutdown releases all mounts before
/// the state directory and the pid file go away. Anything left behind is
/// warned about rather than failing the shutdown: the directory removal after
/// this reports what it could not take.
fn destroy_all_for_ephemeral_shutdown(config: &DaemonConfig) {
    for sandbox in crate::sandbox::list_all_sandbox_items(&config.state_dir).unwrap_or_default() {
        match crate::sandbox::destroy_sandbox_with_mode(
            &config.state_dir,
            sandbox.id.as_str(),
            crate::workspace::CleanupMode::Force,
        ) {
            Ok(report) if report.retained.is_empty() => {}
            Ok(report) => tracing::warn!(
                "ephemeral shutdown retained resources in sandbox {}: {}",
                sandbox.id,
                report.retained_summary()
            ),
            Err(error) => tracing::warn!(
                "ephemeral shutdown could not destroy sandbox {}: {error:#}",
                sandbox.id
            ),
        }
    }
}

/// Drain the running operations, report what did not finish, and join the workers.
///
/// Shutdown stops accepting new requests, waits a bounded time for the operations
/// already running, and then names whatever is left. Their journals survive, so
/// the next daemon start finishes or rolls back the interrupted work; this report
/// is what makes that visible now.
fn finish_shutdown(
    services: &services::DaemonServices,
    workers: Option<Arc<workers::RequestWorkerPool>>,
) {
    notify::stopping();
    let grace = shutdown::shutdown_grace();
    let remaining = services.active_operations.wait_for_drain(grace);
    shutdown::report_incomplete_operations(&remaining, grace);

    if let Some(workers) = workers {
        match Arc::try_unwrap(workers) {
            Ok(workers) => {
                let unfinished = workers.finish_within(shutdown::WORKER_JOIN_GRACE);
                if unfinished > 0 {
                    tracing::error!(
                        "daemon shutdown left {} request worker(s) still running",
                        unfinished
                    );
                }
            }
            Err(workers) => {
                // A handshake thread still holds the pool (drain timed out):
                // close the queues so workers exit, and do not block shutdown
                // on threads the process exit is about to reap.
                workers.close_queues();
                tracing::warn!("daemon shutdown detached a still-held request worker pool");
            }
        }
    }
    crate::network::netd::shutdown();
}

fn serve(
    listener: UnixListener,
    tls_listener: Option<tls::TlsListener>,
    config: &DaemonConfig,
    shutdown: &Arc<AtomicBool>,
    services: &services::DaemonServices,
    shutdown_wait: &OwnedFd,
) -> Result<Arc<workers::RequestWorkerPool>> {
    listener
        .set_nonblocking(true)
        .context("failed to make daemon listener nonblocking")?;
    let workers = Arc::new(workers::RequestWorkerPool::new(config, shutdown, services)?);
    loop {
        if shutdown_requested(shutdown) {
            break;
        }

        let tls_ready = wait_for_listener(&listener, tls_listener.as_ref(), shutdown_wait)?;
        if shutdown_requested(shutdown) {
            break;
        }

        if tls_ready {
            if let Some(tls_listener) = &tls_listener {
                if let Err(error) = tls_listener.accept(&workers) {
                    tracing::warn!("TLS accept failed: {error:#}");
                }
            }
        }

        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                continue;
            }
            Err(error) => {
                tracing::warn!("sandbox daemon accept error: {error}");
                continue;
            }
        };

        workers.submit(stream)?;
    }

    if let Some(tls_listener) = &tls_listener {
        tls_listener.wait_handshakes_drained(Duration::from_secs(5));
    }
    Ok(workers)
}

/// Wait until a client connects or a shutdown is requested, without polling.
///
/// The wait blocks indefinitely and ends on either event, so an idle daemon does
/// no work at all and a shutdown is noticed at once rather than at the next
/// periodic wakeup. The shutdown side is a pipe: the signal handler and the worker
/// that serves a shutdown request both write one byte to it, which is the only
/// thing a signal handler is allowed to do to interrupt a wait.
fn wait_for_listener(
    listener: &UnixListener,
    tls_listener: Option<&tls::TlsListener>,
    shutdown_wait: &OwnedFd,
) -> Result<bool> {
    let mut descriptors = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: shutdown_wait.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: tls_listener.map_or(-1, |tls| tls.listener().as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let count = if tls_listener.is_some() { 3 } else { 2 };
    loop {
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), count, -1) };
        if result > 0 {
            if descriptors[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                bail!(
                    "daemon listener became unusable (poll events 0x{:x})",
                    descriptors[0].revents
                );
            }
            if descriptors[2].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                bail!(
                    "daemon TLS listener became unusable (poll events 0x{:x})",
                    descriptors[2].revents
                );
            }
            if descriptors[1].revents != 0 {
                // Drain the byte, so a wakeup that has already been acted on does
                // not make the next wait return immediately.
                let mut byte = [0u8; 1];
                unsafe { libc::read(descriptors[1].fd, byte.as_mut_ptr().cast(), 1) };
            }
            return Ok(descriptors[2].revents & libc::POLLIN != 0);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error).context("failed to wait for daemon listener readiness");
    }
}

#[cfg(test)]
#[path = "../../tests/src/daemon/mod.rs"]
mod tests;
