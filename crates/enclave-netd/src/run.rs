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

use anyhow::Context;

use super::control::{bind, read_line, send_line, DaemonToNetd, ForwarderStats, NetdToDaemon};
use super::enforce::{complete_insert, Enforcer, InsertClient, PendingInserts, PolicyTable};
use super::forwarder::{Forwarder, RECORD_CHANNEL_CAP};
use super::record::DecisionRecord;

/// Serve DNS on `listen` (forwarding to `upstreams`) until the daemon
/// says otherwise, plus one transparent-proxy listener per pushed
/// workspace, bound inside its netns. Returns when shutdown completes.
pub fn run(listen: SocketAddr, upstreams: Vec<SocketAddr>, control: &Path) -> anyhow::Result<()> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Mutex::new(ForwarderStats::default()));
    let (records_send, records_recv) = mpsc::sync_channel(RECORD_CHANNEL_CAP);
    let policies: PolicyTable = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let pending: PendingInserts = Arc::new(Mutex::new(std::collections::HashMap::new()));

    let mut forwarder = Forwarder::new(
        listen,
        upstreams,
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
    let enforcer = Enforcer::new(
        Arc::clone(&policies),
        InsertClient::new(Arc::clone(&writer), Arc::clone(&pending)),
        records_send.clone(),
        Arc::clone(&stats),
        Arc::clone(&observed),
    );
    // Built before the forwarder takes `policies`; served after the pump.
    // Explicit-mode dials resolve through the same listen address the
    // workspace resolver serves.
    let proxy = super::proxy::Proxy::new(
        Arc::clone(&policies),
        records_send,
        Arc::clone(&stats),
        Arc::clone(&observed),
        Arc::clone(&shutdown),
        listen,
    );
    forwarder.set_enforcer(enforcer);
    spawn_op_thread(
        control,
        Arc::clone(&shutdown),
        policies,
        pending,
        Arc::clone(&writer),
        proxy.clone(),
    )?;
    let pump = spawn_pump(writer, records_recv, Arc::clone(&stats))?;

    forwarder.serve_on(udp, tcp)?;
    // serve_on returned: the flag is set. Dropping our sender lets the pump
    // see disconnect once straggler connections finish, then it flushes
    // stats and exits; joining it bounds shutdown by the slowest conn.
    // Proxy accept threads notice the same flag; dropping the proxy here
    // ends them.
    drop(proxy);
    drop(forwarder);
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

fn spawn_op_thread(
    control: UnixStream,
    shutdown: Arc<AtomicBool>,
    policies: PolicyTable,
    pending: PendingInserts,
    writer: Arc<Mutex<UnixStream>>,
    proxy: super::proxy::Proxy,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    let mut reader = BufReader::new(control);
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
                        generation,
                        bundle,
                        admin,
                        ipv6_egress,
                        host_local_allowed,
                        runtime_pid,
                        runtime_starttime_ticks,
                    }) => {
                        apply_policy(
                            &policies,
                            &writer,
                            workspace_ip,
                            generation,
                            bundle,
                            admin,
                            ipv6_egress,
                            host_local_allowed,
                            runtime_pid,
                            runtime_starttime_ticks,
                        );
                        if let Some(installed) = policies
                            .lock()
                            .ok()
                            .and_then(|table| table.get(&workspace_ip).cloned())
                        {
                            proxy.ensure_workspace(workspace_ip, runtime_pid, &installed);
                        }
                    }
                    Ok(DaemonToNetd::RemovePolicy { workspace_ip }) => {
                        if let Ok(mut table) = policies.lock() {
                            table.remove(&workspace_ip);
                        }
                        proxy.remove_workspace(workspace_ip);
                        eprintln!("netd: policy removed for {workspace_ip}");
                    }
                    Ok(DaemonToNetd::InsertResult { id, admitted, .. }) => {
                        complete_insert(&pending, id, admitted);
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

/// Compile and install one workspace's policy. A bundle that does not
/// compile is reported back and the previous policy stays in force; the
/// daemon always pre-compiles, so this only fires on version skew.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn apply_policy(
    policies: &PolicyTable,
    writer: &Arc<Mutex<UnixStream>>,
    workspace_ip: std::net::IpAddr,
    generation: u64,
    bundle: enclave_netpolicy::compiler::RawPolicyBundle,
    admin: enclave_netpolicy::policy::AdminFlags,
    ipv6_egress: bool,
    host_local_allowed: bool,
    runtime_pid: Option<u32>,
    runtime_starttime_ticks: Option<u64>,
) {
    match enclave_netpolicy::compiler::compile(bundle, admin) {
        Ok(compiled) => {
            let netns =
                runtime_pid.and_then(|pid| super::enforce::pin_netns(pid, runtime_starttime_ticks));
            let workspace = super::enforce::WorkspacePolicy {
                generation,
                compiled,
                ipv6_egress,
                host_local_allowed,
                netns: std::sync::Mutex::new(netns),
            };
            if let Ok(mut table) = policies.lock() {
                table.insert(workspace_ip, Arc::new(workspace));
            }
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

fn spawn_pump(
    writer: Arc<Mutex<UnixStream>>,
    records: mpsc::Receiver<DecisionRecord>,
    stats: Arc<Mutex<ForwarderStats>>,
) -> anyhow::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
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
        })
        .map_err(|error| anyhow::anyhow!("netd: cannot spawn record pump: {error}"))
}
