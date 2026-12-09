use super::*;

/// Start supervision with production defaults: the resolver address on the
/// bridge and the host's upstreams. Blocks until the first `Ready`.
pub fn ensure_running(state_dir: &Path) -> Result<()> {
    ensure_netd_address()?;
    let control = state_dir.join("network").join("netd.sock");
    ensure_running_with(
        state_dir,
        NetdOptions {
            binary: netd_binary(),
            listen: format!("{NETD_IP}:{NETD_PORT}").parse().expect("netd addr"),
            upstreams: netd_upstreams()?,
            control,
        },
    )
}

/// Start supervision with explicit options (tests drive loopback here).
/// Blocks until the first `Ready` or the timeout.
pub fn ensure_running_with(state_dir: &Path, options: NetdOptions) -> Result<()> {
    {
        let mut guard = lock();
        if guard.running {
            return Ok(());
        }
        if !options.binary.is_file() {
            bail!(
                "enclave-netd binary not found at {}",
                options.binary.display()
            );
        }
        guard.running = true;
        guard.ready = false;
        guard.shutdown = Arc::new(AtomicBool::new(false));
    }
    // From here, failure must unpublish running: leaving it set would make
    // later ensure calls return Ok against a supervisor that never started.
    let started = (|| -> Result<()> {
        if let Some(parent) = options.control.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let state_dir = state_dir.to_path_buf();
        serve_fd_channel(&state_dir)?;
        std::thread::Builder::new()
            .name("netd-supervisor".to_string())
            .spawn(move || supervise(state_dir, options))
            .context("failed to spawn netd supervisor")?;
        // The supervisor retries forever, so the timeout here is the failure
        // signal: no Ready in time means every generation failed fast.
        let deadline = Instant::now() + ENSURE_TIMEOUT;
        loop {
            if lock().ready {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("enclave-netd did not become ready within 15s; see daemon log");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    })();
    if started.is_err() {
        let mut guard = lock();
        // Signal the supervisor thread to stop: clearing running alone
        // leaves it retrying orphan generations whose netd children fight
        // the next ensure's generation over the listen port.
        guard.shutdown.store(true, Ordering::Relaxed);
        guard.running = false;
        guard.ready = false;
    }
    started
}

/// Whether supervision has a ready generation. The scrape reads
/// this rather than querying: a scrape must not start the supervisor.
pub(crate) fn is_ready() -> bool {
    lock().ready
}

/// Stop supervision and the child. Bounded by [`SHUTDOWN_GRACE`]; the
/// supervisor thread exits itself once the child is gone.
pub fn shutdown() {
    let child = lock().child.take();
    let mut control = lock().control_write.take();
    lock().shutdown.store(true, Ordering::Relaxed);
    if let Some(control) = control.as_mut() {
        let _ = send_line(control, &DaemonToNetd::Shutdown);
    }
    if let Some(mut child) = child {
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    tracing::warn!("enclave-netd ignored shutdown; killing");
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }
    lock().running = false;
}

fn supervise(state_dir: PathBuf, options: NetdOptions) {
    let shutdown = lock().shutdown.clone();
    let mut backoff = Duration::from_secs(1);
    while !shutdown.load(Ordering::Relaxed) {
        match run_generation(&state_dir, &options, &shutdown) {
            Ok(()) => {
                backoff = Duration::from_secs(1);
                mark_enforcer_unhealthy("generation exited");
            }
            Err(error) => {
                tracing::warn!("enclave-netd generation failed: {error:#}");
                mark_enforcer_unhealthy(&format!("{error:#}"));
            }
        }
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
    // A successor generation may already be running in-process (ensure
    // after a timeout); only the current generation clears the flag.
    let mut guard = lock();
    if Arc::ptr_eq(&guard.shutdown, &shutdown) {
        guard.running = false;
    }
}

/// Record a failed generation: the first failure publishes
/// `enforcer_unhealthy`; retries stay silent until a generation
/// reports ready again (which publishes `enforcer_recovered`).
/// Shutdown exits never publish: stopping is not a failure.
fn mark_enforcer_unhealthy(reason: &str) {
    let mut guard = lock();
    if guard.shutdown.load(Ordering::Relaxed) || !guard.enforcer_healthy {
        return;
    }
    guard.enforcer_healthy = false;
    if let Some(broker) = guard.broker.clone() {
        broker.publish(
            enclave_protocol::EventType::NetworkEnforcerUnhealthy,
            None,
            None,
            None,
            serde_json::json!({ "reason": reason }),
        );
    }
}

fn mark_enforcer_recovered() {
    let mut guard = lock();
    if guard.enforcer_healthy {
        return;
    }
    guard.enforcer_healthy = true;
    if let Some(broker) = guard.broker.clone() {
        broker.publish(
            enclave_protocol::EventType::NetworkEnforcerRecovered,
            None,
            None,
            None,
            serde_json::json!({}),
        );
    }
}

/// One child from spawn to EOF. `Ok` means it lived and exited (or we are
/// shutting down); `Err` means it never got going.
fn run_generation(
    state_dir: &Path,
    options: &NetdOptions,
    shutdown: &Arc<AtomicBool>,
) -> Result<()> {
    let mut command = Command::new(&options.binary);
    command
        .arg("--listen")
        .arg(options.listen.to_string())
        .arg("--control")
        .arg(&options.control)
        .arg("--state-dir")
        .arg(state_dir);
    for upstream in &options.upstreams {
        command.arg("--upstream").arg(upstream.to_string());
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut child = command
        .spawn()
        .with_context(|| format!("failed to spawn {}", options.binary.display()))?;
    if !Arc::ptr_eq(&lock().shutdown, shutdown) {
        // Superseded by a newer ensure while spawning: publishing this
        // child would overwrite the successor's handle (and a later reap
        // would kill the successor). Kill ours and stand down.
        let _ = child.kill();
        let _ = child.wait();
        bail!("netd supervision superseded by a newer generation");
    }
    lock().child = Some(child);
    let stream = connect_control(&options.control, shutdown)?;
    stream.set_read_timeout(Some(READY_TIMEOUT)).ok();
    let mut reader = BufReader::new(stream.try_clone().context("clone control")?);
    let first = read_line(&mut reader).context("read netd greeting")?;
    let ready = first
        .as_deref()
        .map(str::trim)
        .and_then(|line| serde_json::from_str::<NetdToDaemon>(line).ok());
    if !matches!(ready, Some(NetdToDaemon::Ready { .. })) {
        bail!("enclave-netd did not report ready (got {first:?})");
    }
    lock().ready = true;
    lock().control_write = Some(stream.try_clone().context("clone control write")?);
    tracing::info!("enclave-netd is ready");
    mark_enforcer_recovered();
    // The pump runs first: repush installs snapshots synchronously and
    // blocks on their acks, so the ack reader must already be live or
    // the first install deadlocks the generation to its timeout.
    let pump_state = state_dir.to_path_buf();
    let pump_shutdown = Arc::clone(shutdown);
    let pump_thread = std::thread::Builder::new()
        .name("netd-pump".to_string())
        .spawn(move || pump(&pump_state, &mut reader, &pump_shutdown))
        .context("spawn netd pump")?;
    repush_all_policies(state_dir);
    let _ = pump_thread.join();
    reap_child(shutdown);
    Ok(())
}

fn reap_child(shutdown: &Arc<AtomicBool>) {
    let mut guard = lock();
    // Only the current generation clears shared state and fails waiters:
    // a superseded generation reaping here would unregister and kill its
    // successor.
    if !Arc::ptr_eq(&guard.shutdown, shutdown) {
        return;
    }
    guard.control_write = None;
    // A dead child answers no acks: fail install waiters now instead
    // of hanging them to the timeout.
    for (_, sender) in snapshot_waits_lock().pending.drain() {
        let _ = sender.try_send(Err("enclave-netd died during install".to_string()));
    }
    for (_, sender) in stats_waits_lock().pending.drain() {
        let _ = sender.try_send(Err("enclave-netd died during stats query".to_string()));
    }
    if let Some(mut child) = guard.child.take() {
        match child.try_wait() {
            Ok(Some(status)) => tracing::debug!("enclave-netd exited: {status}"),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// The supervised netd child's pid, for fd-channel peer pinning.
pub(crate) fn netd_pid() -> Option<u32> {
    lock().child.as_ref().map(|child| child.id())
}
