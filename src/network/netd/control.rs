use super::*;

/// Read the live forwarder counters from the running `netd`. Unlike
/// installs this never starts the supervisor: a missing `netd` fails
/// with `NetworkEnforcerUnavailable` so callers can report it down.
pub fn stats_snapshot() -> Result<ForwarderStats> {
    let (id, receiver) = {
        let mut waits = stats_waits_lock();
        let id = waits.next_id;
        waits.next_id += 1;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        waits.pending.insert(id, sender);
        (id, receiver)
    };
    if let Err(error) = send_op(&DaemonToNetd::StatsRequest { id }) {
        complete_stats_query(id, Err("control write failed".to_string()));
        return Err(error);
    }
    match receiver.recv_timeout(STATS_QUERY_TIMEOUT) {
        Ok(Ok(stats)) => Ok(stats),
        Ok(Err(error)) => Err(crate::error::coded(
            crate::error::ErrorCode::NetworkEnforcerUnavailable,
            format!("enclave-netd stats query failed: {error}"),
        )),
        Err(_) => {
            complete_stats_query(id, Err("stats query timed out".to_string()));
            Err(crate::error::coded(
                crate::error::ErrorCode::NetworkEnforcerUnavailable,
                "enclave-netd stats query timed out".to_string(),
            ))
        }
    }
}

/// Send one op to the current generation. Fails loud when no generation
/// is up: callers must not mistake a dropped policy push for enforcement.
pub(crate) fn send_op(op: &DaemonToNetd) -> Result<()> {
    let mut guard = lock();
    let Some(control) = guard.control_write.as_mut() else {
        return Err(crate::error::coded(
            crate::error::ErrorCode::NetworkEnforcerUnavailable,
            "enclave-netd is not running",
        ));
    };
    send_line(control, op).map_err(|error| {
        crate::error::coded(
            crate::error::ErrorCode::NetworkEnforcerUnavailable,
            format!("enclave-netd control write failed: {error:#}"),
        )
    })
}

/// Wait for `netd` to bind its control socket, then connect. Gives up on
/// shutdown so `shutdown()` never blocks behind a dead spawn.
pub(crate) fn connect_control(control: &Path, shutdown: &Arc<AtomicBool>) -> Result<UnixStream> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            bail!("shutdown while waiting for enclave-netd control socket");
        }
        match connect(control) {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() < deadline => std::thread::sleep(CONNECT_RETRY),
            Err(error) => return Err(error).context("connect to enclave-netd control"),
        }
    }
}

/// Consume records until EOF or shutdown. Runs on the supervisor thread;
/// one generation, one connection, no interleaving to get wrong.
pub(crate) fn pump(
    state_dir: &Path,
    reader: &mut BufReader<UnixStream>,
    shutdown: &Arc<AtomicBool>,
) {
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        let line = match read_line(reader) {
            Ok(Some(line)) => line,
            Ok(None) => return,
            Err(error) => {
                let kind = error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind);
                if matches!(
                    kind,
                    Some(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
                ) {
                    continue;
                }
                tracing::warn!("enclave-netd control read failed: {error:#}");
                return;
            }
        };
        match serde_json::from_str::<NetdToDaemon>(line.trim()) {
            Ok(NetdToDaemon::Record(record)) => {
                if let Err(error) = decision_log::ingest(state_dir, *record) {
                    tracing::warn!("decision log ingest failed: {error:#}");
                }
            }
            Ok(NetdToDaemon::Stats(stats)) => {
                tracing::info!(
                    queries = stats.queries,
                    forwarded = stats.forwarded,
                    malformed = stats.dropped_malformed,
                    upstream_errors = stats.upstream_errors,
                    records_dropped = stats.records_dropped,
                    "enclave-netd generation ended"
                );
            }
            Ok(NetdToDaemon::InsertAddrs {
                id,
                workspace_ip,
                generation,
                name,
                rule,
                addrs,
                ttl_secs,
            }) => {
                let (admitted, reason) = handle_insert(
                    &mut gate_lock(),
                    workspace_ip,
                    generation,
                    &name,
                    rule.as_deref(),
                    &addrs,
                    ttl_secs,
                    &|ip| resolve_insertion_target(state_dir, ip),
                    &exec_insertion,
                );
                let result = DaemonToNetd::InsertResult {
                    id,
                    admitted,
                    reason,
                };
                if let Err(error) = send_op(&result) {
                    tracing::warn!("insertion verdict did not send: {error:#}");
                }
            }
            Ok(NetdToDaemon::InsertDoh {
                id,
                workspace_ip,
                generation,
                name,
                addrs,
                ttl_secs,
            }) => {
                let (admitted, reason) = handle_insert_doh(
                    &mut gate_lock(),
                    workspace_ip,
                    generation,
                    &name,
                    &addrs,
                    ttl_secs,
                    &|addrs| doh_uncovered_addrs(state_dir, addrs),
                    &|ip| resolve_insertion_target(state_dir, ip),
                    &exec_insertion,
                );
                let result = DaemonToNetd::InsertResult {
                    id,
                    admitted,
                    reason,
                };
                if let Err(error) = send_op(&result) {
                    tracing::warn!("doh insertion verdict did not send: {error:#}");
                }
            }
            Ok(NetdToDaemon::PolicyRejected {
                workspace_ip,
                error,
            }) => {
                // The daemon pre-compiles every push, so a rejection means
                // version skew with the `netd` binary. Insertions stop
                // admitting for the workspace; the nft layer still holds
                // whatever it was last told, and the error is loud.
                gate_lock().clear(workspace_ip);
                // remove_policy refreshes the union after clearing; a
                // rejection must too, or the workspace's hosts stay in
                // the CA name constraints until an unrelated mutation.
                super::refresh_issuer_union();
                tracing::error!("enclave-netd rejected the policy for {workspace_ip}: {error}");
            }
            Ok(NetdToDaemon::SnapshotInstalled { id, ok, error, .. }) => {
                complete_snapshot_install(
                    id,
                    ok.then_some(()).ok_or_else(|| {
                        error.unwrap_or_else(|| "snapshot install refused".to_string())
                    }),
                );
            }
            Ok(NetdToDaemon::StatsSnapshot { id, stats }) => {
                complete_stats_query(id, Ok(stats));
            }
            Ok(NetdToDaemon::Ready { .. }) => {}
            Ok(NetdToDaemon::DialRequest { id, .. }) | Ok(NetdToDaemon::BindRequest { id, .. }) => {
                tracing::warn!("fd request {id} on the control stream; ignoring");
            }
            Err(error) => tracing::warn!("bad netd control line: {error}"),
        }
    }
}
