//! The `enclave-netd` server loop, shared by the shipped binary.
//!
//! Startup order is the contract: bind DNS first, then accept the daemon on
//! the control socket and report `Ready` — so `Ready` means queries are
//! already servable. The record pump owns the control writer; the op thread
//! only reads. Any EOF means the daemon is gone, and `netd` exits rather
//! than orphaning a resolver nobody supervises.

use std::io::BufReader;
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use anyhow::Context;

use super::control::{bind, read_line, send_line, DaemonToNetd, ForwarderStats, NetdToDaemon};
use super::enforce::{complete_insert, Enforcer, InsertClient, PendingInserts, PolicyTable};
use super::forwarder::{Forwarder, RECORD_CHANNEL_CAP};
use super::record::DecisionRecord;

/// Serve DNS on `listen` (forwarding to `upstreams`) until the daemon
/// says otherwise, plus one transparent-proxy listener per pushed
/// workspace, bound inside its netns. Returns when shutdown completes.
pub fn run(
    listen: SocketAddr,
    upstreams: Vec<SocketAddr>,
    control: &Path,
    state_dir: &Path,
) -> anyhow::Result<()> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Mutex::new(ForwarderStats::default()));
    let (records_send, records_recv) = mpsc::sync_channel(RECORD_CHANNEL_CAP);
    let policies: PolicyTable = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let pending: PendingInserts = Arc::new(Mutex::new(std::collections::HashMap::new()));

    let upstreams = Arc::new(upstreams);
    let mut forwarder = Forwarder::new(
        listen,
        (*upstreams).clone(),
        records_send.clone(),
        Arc::clone(&stats),
        Arc::clone(&shutdown),
    );
    let (udp, tcp) = forwarder
        .bind()
        .with_context(|| format!("netd: cannot bind DNS on {listen}"))?;
    let bound = udp.local_addr()?;

    let listener = bind(control)
        .with_context(|| format!("netd: cannot bind control {}", control.display()))?;
    listener
        .set_nonblocking(true)
        .context("netd: cannot set control nonblocking")?;
    // Sockets bound: shed privilege before serving anything. Every
    // thread spawned below inherits the confinement.
    super::lockdown::lockdown().context("netd: lockdown failed")?;
    eprintln!("netd: DNS on {bound}, waiting for the daemon on control socket");
    let control = await_daemon(&listener)?;
    drop(listener);
    control
        .set_nonblocking(false)
        .context("netd: cannot set control blocking")?;

    let writer = Arc::new(Mutex::new(
        control
            .try_clone()
            .context("netd: cannot clone control stream")?,
    ));
    // A stalled daemon must not wedge every control writer forever: the
    // insert path blocks on this mutex + a blocking write, and the op
    // thread sends acks on the same socket. A write timeout fails sends
    // closed (inserts refuse) instead of hanging the UDP loop.
    writer
        .lock()
        .map_err(|_| anyhow::anyhow!("netd: control writer poisoned"))?
        .set_write_timeout(Some(std::time::Duration::from_secs(5)))
        .context("netd: cannot set control write timeout")?;
    {
        let mut writer = writer
            .lock()
            .map_err(|_| anyhow::anyhow!("netd: control writer poisoned"))?;
        send_line(
            &mut writer,
            &NetdToDaemon::Ready {
                version: env!("CARGO_PKG_VERSION").to_string(),
                pid: std::process::id(),
                dns: bound,
            },
        )
        .context("netd: cannot report ready")?;
    }

    let observed = Arc::new(super::enforce::ObservedTable::new());
    let snapshots = Arc::new(enclave_netpolicy::lists::SnapshotStore::new());
    let enforcer = Arc::new(Enforcer::new(
        Arc::clone(&policies),
        InsertClient::new(Arc::clone(&writer), Arc::clone(&pending)),
        records_send.clone(),
        Arc::clone(&stats),
        Arc::clone(&observed),
        Arc::clone(&snapshots),
    ));
    // Built before the forwarder takes `policies`; served after the pump.
    // Explicit-mode dials resolve through the enforcer in-process under
    // the workspace's identity. Interception builds lazily per flow:
    // the issuer appears only after the first URL-policy push, and
    // without it flows deny at intercept, never splice blind.
    let proxy = super::proxy::Proxy::new(
        Arc::clone(&policies),
        records_send,
        Arc::clone(&stats),
        Arc::clone(&observed),
        Arc::clone(&shutdown),
        Arc::clone(&snapshots),
        state_dir.to_path_buf(),
        super::fdpass::FdClient::new(super::fdpass::FdClient::channel_path(state_dir)),
        Arc::clone(&enforcer),
        Arc::clone(&upstreams),
    );
    let cache = enforcer.cache_handle();
    forwarder.set_enforcer(enforcer);
    spawn_op_thread(
        control,
        Arc::clone(&shutdown),
        policies,
        pending,
        Arc::clone(&writer),
        proxy.clone(),
        snapshots,
        cache,
        Arc::clone(&stats),
    )?;
    let (pump, pump_done) = spawn_pump(writer, records_recv, Arc::clone(&stats))?;

    forwarder.serve_on(udp, tcp)?;
    // serve_on returned: the flag is set. Dropping our sender lets the pump
    // see disconnect once straggler connections finish, then it flushes
    // stats and exits. The wait is bounded: a stalled connection delays
    // shutdown by the grace period, never hangs it. Proxy accept threads
    // notice the same flag; dropping the proxy here ends them.
    drop(proxy);
    drop(forwarder);
    if pump_done.recv_timeout(PUMP_SHUTDOWN_GRACE).is_err() {
        eprintln!("netd: record pump still flushing after grace; exiting anyway");
        return Ok(());
    }
    pump.join()
        .map_err(|_| anyhow::anyhow!("netd: record pump panicked"))?;
    eprintln!("netd: shutdown complete");
    Ok(())
}

/// Wait up to 30s for the daemon that spawned us. A `netd` nobody adopts
/// is a bug; exiting beats holding port 53 as an orphan.
fn await_daemon(listener: &std::os::unix::net::UnixListener) -> anyhow::Result<UnixStream> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!("netd: no daemon connected within 30s");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(error) => return Err(error).context("netd: control accept failed"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_op_thread(
    control: UnixStream,
    shutdown: Arc<AtomicBool>,
    policies: PolicyTable,
    pending: PendingInserts,
    writer: Arc<Mutex<UnixStream>>,
    proxy: super::proxy::Proxy,
    snapshots: Arc<enclave_netpolicy::lists::SnapshotStore>,
    cache: Arc<super::enforce::DnsCache>,
    stats: Arc<Mutex<ForwarderStats>>,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    let mut reader = BufReader::new(control);
    // Proxy ensures run on a serial executor thread, not inline here:
    // ensure_workspace can block up to the 10s fd-channel bind, which
    // starved InsertResult delivery on this loop (pending inserts hit
    // their timeout and SERVFAIL during proxy (re)binds). The channel
    // preserves op ordering (ensure/remove stay in arrival order).
    enum ProxyOp {
        Ensure(
            std::net::IpAddr,
            Option<u32>,
            Arc<super::enforce::WorkspacePolicy>,
        ),
        Remove(std::net::IpAddr),
    }
    let (proxy_tx, proxy_rx) = std::sync::mpsc::channel::<ProxyOp>();
    let proxy = Arc::new(proxy);
    {
        let proxy = Arc::clone(&proxy);
        let _ = std::thread::Builder::new()
            .name("netd-proxy-ensure".to_string())
            .spawn(move || {
                while let Ok(op) = proxy_rx.recv() {
                    match op {
                        ProxyOp::Ensure(ip, pid, policy) => {
                            proxy.ensure_workspace(ip, pid, &policy)
                        }
                        ProxyOp::Remove(ip) => proxy.remove_workspace(ip),
                    }
                }
            });
    }
    std::thread::Builder::new()
        .name("netd-control".to_string())
        .spawn(move || loop {
            match read_line(&mut reader) {
                Ok(Some(line)) => match serde_json::from_str::<DaemonToNetd>(line.trim()) {
                    Ok(DaemonToNetd::Shutdown) => {
                        eprintln!("netd: shutdown requested");
                        shutdown.store(true, Ordering::Relaxed);
                        return;
                    }
                    Ok(DaemonToNetd::SetPolicy {
                        workspace_ip,
                        workspace_name,
                        generation,
                        bundle,
                        admin,
                        ipv6_egress,
                        host_local_allowed,
                        runtime_pid,
                        runtime_starttime_ticks: _,
                        doh,
                        ca_dir,
                    }) => {
                        apply_policy(
                            &policies,
                            &writer,
                            &cache,
                            workspace_ip,
                            workspace_name,
                            generation,
                            bundle,
                            admin,
                            ipv6_egress,
                            host_local_allowed,
                            doh,
                            ca_dir,
                        );
                        if let Some(installed) = policies
                            .lock()
                            .ok()
                            .and_then(|table| table.get(&workspace_ip).cloned())
                        {
                            if proxy_tx
                                .send(ProxyOp::Ensure(workspace_ip, runtime_pid, installed))
                                .is_err()
                            {
                                eprintln!("netd: proxy executor gone for {workspace_ip}");
                            }
                        }
                    }
                    Ok(DaemonToNetd::RemovePolicy { workspace_ip }) => {
                        if let Ok(mut table) = policies.lock() {
                            table.remove(&workspace_ip);
                        }
                        if proxy_tx.send(ProxyOp::Remove(workspace_ip)).is_err() {
                            eprintln!("netd: proxy executor gone for {workspace_ip} removal");
                        }
                        cache.evict_workspace(workspace_ip);
                        eprintln!("netd: policy removed for {workspace_ip}");
                    }
                    Ok(DaemonToNetd::SnapshotInstall {
                        id,
                        name,
                        version,
                        path,
                        digest,
                        entry_count,
                    }) => {
                        // Installs rebuild multi-million-entry tables, so
                        // they run off-thread; the op loop keeps serving
                        // policy pushes meanwhile. Queries keep matching
                        // the previous snapshot until the swap lands.
                        let snapshots = Arc::clone(&snapshots);
                        let writer = Arc::clone(&writer);
                        let ack_writer = Arc::clone(&writer);
                        let ack_name = name.clone();
                        let ack_version = version.clone();
                        let label = format!("{name}@{version}");
                        let thread = format!("netd-snapshot-{label}");
                        if std::thread::Builder::new()
                            .name(thread)
                            .spawn(move || {
                                install_snapshot(
                                    &snapshots,
                                    &writer,
                                    id,
                                    &name,
                                    &version,
                                    &path,
                                    &digest,
                                    entry_count,
                                );
                            })
                            .is_err()
                        {
                            // Ack the failure now: without it the daemon
                            // blocks for the full SNAPSHOT_INSTALL_TIMEOUT
                            // before the apply fails.
                            eprintln!("netd: cannot spawn snapshot install for {label}");
                            match ack_writer.lock() {
                                Ok(mut stream) => {
                                    let _ = send_line(
                                        &mut stream,
                                        &NetdToDaemon::SnapshotInstalled {
                                            id,
                                            name: ack_name.clone(),
                                            version: ack_version.clone(),
                                            ok: false,
                                            error: Some(
                                                "failed to spawn snapshot install thread".to_string(),
                                            ),
                                        },
                                    );
                                }
                                Err(_) => {
                                    eprintln!("netd: control writer poisoned; install ack lost for {label}");
                                }
                            }
                        }
                    }
                    Ok(DaemonToNetd::SnapshotRemove { name, version }) => {
                        snapshots.remove(&name, &version);
                        eprintln!("netd: snapshot removed for {name}@{version}");
                    }
                    Ok(DaemonToNetd::InsertResult { id, admitted, .. }) => {
                        complete_insert(&pending, id, admitted);
                    }
                    Ok(DaemonToNetd::StatsRequest { id }) => {
                        let mut snapshot =
                            stats.lock().map(|stats| stats.clone()).unwrap_or_default();
                        snapshot.proxy_live = proxy.live_snapshot();
                        let message = NetdToDaemon::StatsSnapshot {
                            id,
                            stats: snapshot,
                        };
                        if let Ok(mut writer) = writer.lock() {
                            let _ = send_line(&mut writer, &message);
                        }
                    }
                    Ok(DaemonToNetd::FdResult { id, .. }) => {
                        eprintln!("netd: fd reply {id} on the control stream; ignoring");
                    }
                    Err(error) => eprintln!("netd: ignoring bad control line: {error}"),
                },
                Ok(None) => {
                    eprintln!("netd: daemon went away; exiting");
                    shutdown.store(true, Ordering::Relaxed);
                    return;
                }
                Err(error) => {
                    eprintln!("netd: control read failed ({error}); exiting");
                    shutdown.store(true, Ordering::Relaxed);
                    return;
                }
            }
        })
        .map_err(|error| anyhow::anyhow!("netd: cannot spawn control thread: {error}"))
}

/// Install one list snapshot from its file: read, digest-check,
/// load, rebuild, swap, ack. Every failure acks `ok: false` so the
/// daemon fails the apply closed instead of going live half-gated.
#[allow(clippy::too_many_arguments)]
fn install_snapshot(
    snapshots: &enclave_netpolicy::lists::SnapshotStore,
    writer: &Arc<Mutex<UnixStream>>,
    id: u64,
    name: &str,
    version: &str,
    path: &std::path::Path,
    digest: &str,
    entry_count: u64,
) {
    let outcome: Result<(), String> = (|| {
        let bytes = std::fs::read(path).map_err(|error| format!("read: {error}"))?;
        if hex_digest(&bytes) != digest {
            return Err("digest mismatch".to_string());
        }
        let entries = enclave_netpolicy::lists::snapshot::load(&bytes)
            .map_err(|error| format!("load: {error}"))?;
        if entries.len() as u64 != entry_count {
            return Err(format!(
                "entry count {} != manifest {}",
                entries.len(),
                entry_count
            ));
        }
        let snapshot = enclave_netpolicy::lists::Snapshot::build(&entries)
            .map_err(|error| format!("build: {error}"))?;
        snapshots.install(name, version, snapshot);
        Ok(())
    })();
    let (ok, error) = match outcome {
        Ok(()) => {
            eprintln!("netd: snapshot installed for {name}@{version}");
            (true, None)
        }
        Err(error) => {
            eprintln!("netd: snapshot install for {name}@{version} failed: {error}");
            (false, Some(error))
        }
    };
    if let Ok(mut writer) = writer.lock() {
        let _ = send_line(
            &mut writer,
            &NetdToDaemon::SnapshotInstalled {
                id,
                name: name.to_string(),
                version: version.to_string(),
                ok,
                error,
            },
        );
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Compile and install one workspace's policy. A bundle that does not
/// compile is reported back and the previous policy stays in force; the
/// daemon always pre-compiles, so this only fires on version skew.
#[allow(clippy::too_many_arguments)]
fn apply_policy(
    policies: &PolicyTable,
    writer: &Arc<Mutex<UnixStream>>,
    cache: &Arc<super::enforce::DnsCache>,
    workspace_ip: std::net::IpAddr,
    workspace_name: String,
    generation: u64,
    bundle: enclave_netpolicy::compiler::RawPolicyBundle,
    admin: enclave_netpolicy::policy::AdminFlags,
    ipv6_egress: bool,
    host_local_allowed: bool,
    doh: Option<String>,
    ca_dir: Option<std::path::PathBuf>,
) {
    match enclave_netpolicy::compiler::compile(bundle, admin) {
        Ok(compiled) => {
            let url_scoped = compiled.policy.url_projection();
            let workspace = super::enforce::WorkspacePolicy {
                generation,
                workspace_name,
                compiled,
                url_scoped,
                ipv6_egress,
                host_local_allowed,
                doh,
                ca_dir,
            };
            if let Ok(mut table) = policies.lock() {
                table.insert(workspace_ip, Arc::new(workspace));
            }
            // The install re-rendered the kernel ruleset: cached
            // answers must resolve fresh so pins re-insert. Without
            // this, same-generation reinstalls serve stale hits that
            // relay into an empty ruleset.
            cache.evict_workspace(workspace_ip);
            eprintln!("netd: policy installed for {workspace_ip} (generation {generation})");
        }
        Err(error) => {
            eprintln!("netd: rejecting policy for {workspace_ip}: {error}");
            let message = NetdToDaemon::PolicyRejected {
                workspace_ip,
                error: error.to_string(),
            };
            if let Ok(mut writer) = writer.lock() {
                let _ = send_line(&mut writer, &message);
            }
        }
    }
}

/// How long shutdown waits for the record pump to flush after the
/// listeners stop. A stalled connection must delay exit, never hang
/// it: the process dies with the pump still joined or not.
const PUMP_SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

fn spawn_pump(
    writer: Arc<Mutex<UnixStream>>,
    records: mpsc::Receiver<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
) -> anyhow::Result<(std::thread::JoinHandle<()>, mpsc::Receiver<()>)> {
    let (done_send, done_recv) = mpsc::channel();
    let handle = std::thread::Builder::new()
        .name("netd-pump".to_string())
        .spawn(move || {
            for record in records {
                let sent = writer
                    .lock()
                    .map(|mut writer| {
                        send_line(&mut writer, &NetdToDaemon::Record(Box::new(record))).is_ok()
                    })
                    .unwrap_or(false);
                if !sent {
                    break;
                }
            }
            let snapshot = stats.lock().map(|stats| stats.clone()).unwrap_or_default();
            if let Ok(mut writer) = writer.lock() {
                let _ = send_line(&mut writer, &NetdToDaemon::Stats(snapshot));
            }
            let _ = done_send.send(());
        })
        .map_err(|error| anyhow::anyhow!("netd: cannot spawn record pump: {error}"))?;
    Ok((handle, done_recv))
}
