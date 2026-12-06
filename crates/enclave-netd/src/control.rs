//! The narrow `netd` control channel: JSON lines over one Unix socket.
//!
//! `netd` binds the socket; the daemon connects once and holds the
//! connection for the process lifetime. The daemon sends `{op}` lines,
//! `netd` replies with `{msg}` lines. Records and insertion requests carry
//! the querier's source IP and the daemon attributes them. `netd` runs
//! with zero capabilities under a seccomp denylist, so every nft set
//! insertion round-trips through the daemon for validation, and every
//! upstream dial and in-netns bind runs in the daemon's privileged
//! helper (sockets pass back over the fd channel).

use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use enclave_netpolicy::compiler::RawPolicyBundle;
use enclave_netpolicy::policy::AdminFlags;
use serde::{Deserialize, Serialize};

use super::record::DecisionRecord;

pub const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `netd` waits for an insertion verdict before failing the
/// resolution closed (SERVFAIL) rather than relaying an unadmitted answer.
pub const INSERT_TIMEOUT: Duration = Duration::from_millis(500);
/// How long the daemon waits for a snapshot install before failing
/// the apply closed. Covers multi-million-entry rebuilds.
pub const SNAPSHOT_INSTALL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the daemon waits for a live stats snapshot. Short: the
/// answer is one counter read, never a rebuild.
pub const STATS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Daemon → `netd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonToNetd {
    Shutdown,
    /// Install (or replace) one workspace's enforcing policy, keyed by the
    /// workspace's source IP. `netd` compiles the bundle itself so the
    /// decision engine it enforces is the one it evaluated.
    SetPolicy {
        workspace_ip: IpAddr,
        generation: u64,
        bundle: RawPolicyBundle,
        admin: AdminFlags,
        /// Human workspace name for block pages and records. Older
        /// senders omit it; empty renders fall back gracefully.
        #[serde(default)]
        workspace_name: String,
        /// Whether the workspace has IPv6 egress. Without it, AAAA queries
        /// answer empty NOERROR instead of upstreaming an unusable family.
        ipv6_egress: bool,
        /// Daemon config: loopback reachable despite hardcoded protections.
        host_local_allowed: bool,
        /// Live runtime pid plus its starttime: `netd` pins the workspace
        /// netns from these, so proxied upstream dials leave through the
        /// workspace's own T1 instead of bypassing it. The starttime kills
        /// pid-reuse races; a mismatch refuses the dial, never guesses.
        /// Absent pid means DNS-only: T3 dials refuse until a push names
        /// the runtime.
        #[serde(default)]
        runtime_pid: Option<u32>,
        #[serde(default)]
        runtime_starttime_ticks: Option<u64>,
        /// Exact built-in DoH reference (`doh-endpoints@N`) whose
        /// matching answers feed the T1 doh sets. `None` disables the
        /// dynamic feed (the static networks still install at apply).
        #[serde(default)]
        doh: Option<String>,
        /// Project CA dir holding this workspace's issuing
        /// intermediate. `None` means the daemon state dir (the
        /// default project); older senders omit it.
        #[serde(default)]
        ca_dir: Option<PathBuf>,
    },
    /// Drop one workspace's policy; its queries forward unfiltered again.
    RemovePolicy {
        workspace_ip: IpAddr,
    },
    /// Verdict on one [`NetdToDaemon::InsertAddrs`] request.
    InsertResult {
        id: u64,
        admitted: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Install one list snapshot version: `netd` reads, digest-checks,
    /// and rebuilds the file, then acks [`NetdToDaemon::SnapshotInstalled`].
    /// Files are immutable once written, so a stable path plus digest
    /// names the content exactly.
    SnapshotInstall {
        id: u64,
        name: String,
        version: String,
        path: std::path::PathBuf,
        digest: String,
        entry_count: u64,
    },
    /// Drop one installed snapshot version. The daemon only sends this
    /// for versions no live policy references.
    SnapshotRemove {
        name: String,
        version: String,
    },
    /// Ask for the live forwarder counters, answered by
    /// [`NetdToDaemon::StatsSnapshot`]. Unlike the shutdown
    /// [`NetdToDaemon::Stats`] flush, this reads the running process.
    StatsRequest {
        id: u64,
    },
    /// Answer one [`NetdToDaemon::DialRequest` / `BindRequest` from
    /// the fd channel. Success means a socket travels next: the
    /// daemon sends one marker byte plus the fd over that same
    /// channel, so `netd` reads the reply and then receives exactly
    /// one fd. Failure carries no fd.
    FdResult {
        id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// `netd` → daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum NetdToDaemon {
    Ready {
        version: String,
        pid: u32,
        dns: std::net::SocketAddr,
    },
    Record(Box<DecisionRecord>),
    Stats(ForwarderStats),
    /// Ask the daemon to admit resolved addresses into the workspace's T1
    /// sets. `netd` relays the answer only after an admitting
    /// [`DaemonToNetd::InsertResult`]; refusal or timeout fails closed.
    InsertAddrs {
        id: u64,
        workspace_ip: IpAddr,
        generation: u64,
        name: String,
        /// Attributing rule, or `None` when the default admitted the name
        /// (the daemon's shared default sets take those addresses).
        rule: Option<String>,
        addrs: Vec<IpAddr>,
        ttl_secs: u64,
    },
    /// Ask the daemon to feed resolved DoH endpoint addresses into the
    /// workspace's T1 doh sets. Same gating as [`NetdToDaemon::InsertAddrs`]
    /// (generation, rate, capacity; the target sets are fixed): `netd`
    /// relays the answer only after an admitting
    /// [`DaemonToNetd::InsertResult`], so an endpoint whose addresses
    /// missed the doh sets never resolves into a bypass.
    InsertDoh {
        id: u64,
        workspace_ip: IpAddr,
        generation: u64,
        name: String,
        addrs: Vec<IpAddr>,
        ttl_secs: u64,
    },
    /// A pushed policy did not compile (version skew: the daemon always
    /// pre-compiles). The previous policy, if any, stays in force.
    PolicyRejected {
        workspace_ip: IpAddr,
        error: String,
    },
    /// Verdict on one [`DaemonToNetd::SnapshotInstall`] request. The
    /// daemon blocks applies on this ack, so a policy whose lists are
    /// not installed never goes live half-gated.
    SnapshotInstalled {
        id: u64,
        name: String,
        version: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Live forwarder counters answering one
    /// [`DaemonToNetd::StatsRequest`].
    StatsSnapshot {
        id: u64,
        stats: ForwarderStats,
    },
    /// Ask the daemon to dial `dst` from the workspace's netns with
    /// the upstream mark set, and pass the connected socket back.
    /// `netd` holds no privilege to `setns` or mark sockets itself;
    /// the daemon validates the workspace is live, dials on a
    /// throwaway thread, and answers [`DaemonToNetd::FdResult`]. Sent
    /// over the fd channel, not the control stream.
    DialRequest {
        id: u64,
        workspace_ip: IpAddr,
        dst: std::net::SocketAddr,
        /// Connect timeout in milliseconds.
        #[serde(default)]
        timeout_ms: u64,
    },
    /// Ask the daemon to bind the T3 listener inside the workspace's
    /// netns and pass the listening socket back. Same channel and
    /// answer as [`NetdToDaemon::DialRequest`].
    BindRequest {
        id: u64,
        workspace_ip: IpAddr,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwarderStats {
    pub queries: u64,
    pub forwarded: u64,
    pub dropped_malformed: u64,
    pub upstream_errors: u64,
    /// Records dropped because the daemon was not consuming (bounded
    /// channel): DNS keeps working, observability degrades loudly.
    pub records_dropped: u64,
    /// Queries answered from the policy cache without upstreaming.
    #[serde(default)]
    pub cache_hits: u64,
    /// Queries denied by workspace policy.
    #[serde(default)]
    pub denied_policy: u64,
    /// Answers dropped for carrying special (rebinding) addresses.
    #[serde(default)]
    pub denied_rebinding: u64,
    /// Answers failed closed because the daemon refused set insertion.
    #[serde(default)]
    pub insert_refused: u64,
    /// HTTPS/SVCB answers forwarded with ECH stripped.
    #[serde(default)]
    pub ech_stripped: u64,
    /// Transparent-proxy connections spliced upstream.
    #[serde(default)]
    pub proxied: u64,
    /// Transparent-proxy connections denied (or refused at capacity).
    #[serde(default)]
    pub proxy_denied: u64,
    /// HTTP requests filtered at T4 (Url enforcement).
    #[serde(default)]
    pub http_requests: u64,
    /// HTTP requests denied at T4.
    #[serde(default)]
    pub http_denied: u64,
    /// Live proxied connections per workspace and mode, filled at
    /// query time from the flow table (empty on the shutdown flush).
    #[serde(default)]
    pub proxy_live: Vec<ProxyLive>,
    /// Connection-setup latency per workspace and mode, accumulated
    /// over the generation: the upstream dial for splices and
    /// plaintext filters, both TLS handshake legs for intercepts.
    #[serde(default)]
    pub proxy_handshakes: Vec<ProxyHandshake>,
}

/// Live proxied connections for one workspace and proxy mode
/// (`splice` for blind relays, `intercept` for TLS-intercepted and
/// HTTP-filtered flows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyLive {
    pub workspace: IpAddr,
    pub mode: String,
    pub connections: u64,
}

/// Accumulated dial/handshake latency for one workspace and mode.
/// Bucket `i` counts observations at or below
/// [`HANDSHAKE_BUCKETS`]`[i]`; sums are microseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyHandshake {
    pub workspace: IpAddr,
    pub mode: String,
    pub count: u64,
    pub sum_micros: u64,
    pub buckets: [u64; HANDSHAKE_BUCKETS.len()],
}

/// Handshake latency bucket bounds, seconds.
pub const HANDSHAKE_BUCKETS: [f64; 8] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1.0, 5.0];

impl ProxyHandshake {
    /// Record one setup latency: cumulative buckets, count, and sum.
    pub fn observe(&mut self, secs: f64, micros: u64) {
        self.count += 1;
        self.sum_micros += micros;
        for (bound, bucket) in HANDSHAKE_BUCKETS.iter().zip(self.buckets.iter_mut()) {
            if secs <= *bound {
                *bucket += 1;
            }
        }
    }
}

/// Bind the control socket, replacing a stale one from a dead `netd`.
pub fn bind(path: &Path) -> anyhow::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(UnixListener::bind(path)?)
}

pub fn connect(path: &Path) -> anyhow::Result<UnixStream> {
    Ok(UnixStream::connect(path)?)
}

pub fn send_line(stream: &mut UnixStream, value: &impl Serialize) -> anyhow::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    Ok(())
}

/// Read one line, discounting nothing: a closed peer yields `Ok(None)`.
pub fn read_line(reader: &mut BufReader<UnixStream>) -> anyhow::Result<Option<String>> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line))
}

/// Split a connected stream into a writer and a buffered reader sharing it.
///
/// `UnixStream::try_clone` gives an independent handle to the same socket;
/// the writer half sends `{op}` lines while the reader half consumes `{msg}`
/// lines, each from its own thread.
pub fn split(stream: UnixStream) -> anyhow::Result<(UnixStream, BufReader<UnixStream>)> {
    let reader = BufReader::new(stream.try_clone()?);
    Ok((stream, reader))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_messages_round_trip_over_a_socket() {
        let dir = std::env::temp_dir().join(format!("enclave-netd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("control.sock");
        let listener = bind(&path).expect("bind");
        let mut client = connect(&path).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        let (mut server_write, mut client_read) =
            (server, BufReader::new(client.try_clone().unwrap()));

        send_line(&mut client, &DaemonToNetd::Shutdown).expect("send op");
        let mut server_read = BufReader::new(server_write.try_clone().unwrap());
        let line = read_line(&mut server_read).expect("read").expect("line");
        let decoded: DaemonToNetd = serde_json::from_str(&line).expect("decode");
        assert_eq!(decoded, DaemonToNetd::Shutdown);

        let record = DecisionRecord::monitor_dns(
            "example.com".to_string(),
            1,
            "10.200.0.10".parse().unwrap(),
            enclave_netpolicy::rule::Protocol::Udp,
            "1.1.1.1:53".parse().unwrap(),
        );
        send_line(&mut server_write, &NetdToDaemon::Record(Box::new(record))).expect("send record");
        let line = read_line(&mut client_read).expect("read").expect("line");
        let decoded: NetdToDaemon = serde_json::from_str(&line).expect("decode");
        assert!(matches!(decoded, NetdToDaemon::Record(_)));

        send_line(&mut client, &DaemonToNetd::StatsRequest { id: 9 }).expect("send stats");
        let line = read_line(&mut server_read).expect("read").expect("line");
        let decoded: DaemonToNetd = serde_json::from_str(&line).expect("decode");
        assert_eq!(decoded, DaemonToNetd::StatsRequest { id: 9 });

        let stats = ForwarderStats {
            queries: 12,
            ..ForwarderStats::default()
        };
        send_line(
            &mut server_write,
            &NetdToDaemon::StatsSnapshot { id: 9, stats },
        )
        .expect("send snapshot");
        let line = read_line(&mut client_read).expect("read").expect("line");
        let decoded: NetdToDaemon = serde_json::from_str(&line).expect("decode");
        match decoded {
            NetdToDaemon::StatsSnapshot { id, stats } => {
                assert_eq!(id, 9);
                assert_eq!(stats.queries, 12);
            }
            other => panic!("expected stats snapshot, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_and_insertion_messages_round_trip() {
        use enclave_netpolicy::compiler::RawPolicyBundle;
        use enclave_netpolicy::policy::{
            AdminFlags, DnsPolicy, Mode, QuicPolicy, ResponsePolicy, TlsPolicy,
        };
        use enclave_netpolicy::rule::EnforcementLevel;

        let bundle = RawPolicyBundle {
            layers: std::collections::BTreeMap::new(),
            mode: Mode::Enforce,
            enforcement: EnforcementLevel::Ip,
            dns: DnsPolicy::default(),
            response: ResponsePolicy::default(),
            quic: QuicPolicy::default(),
            tls: TlsPolicy::default(),
        };
        let set = DaemonToNetd::SetPolicy {
            workspace_ip: "10.200.0.10".parse().unwrap(),
            workspace_name: "app".to_string(),
            generation: 7,
            bundle,
            admin: AdminFlags::default(),
            ipv6_egress: false,
            host_local_allowed: false,
            runtime_pid: Some(4242),
            runtime_starttime_ticks: Some(99),
            doh: Some("doh-endpoints@1".to_string()),
            ca_dir: None,
        };
        let rendered = serde_json::to_string(&set).expect("serialize");
        assert!(rendered.contains("\"op\":\"set_policy\""));
        let decoded: DaemonToNetd = serde_json::from_str(&rendered).expect("decode");
        assert_eq!(decoded, set);

        let remove = DaemonToNetd::RemovePolicy {
            workspace_ip: "10.200.0.10".parse().unwrap(),
        };
        let rendered = serde_json::to_string(&remove).expect("serialize");
        assert!(rendered.contains("\"op\":\"remove_policy\""));
        assert_eq!(
            serde_json::from_str::<DaemonToNetd>(&rendered).expect("decode"),
            remove
        );

        let result = DaemonToNetd::InsertResult {
            id: 3,
            admitted: false,
            reason: Some("at capacity".to_string()),
        };
        let rendered = serde_json::to_string(&result).expect("serialize");
        assert_eq!(
            serde_json::from_str::<DaemonToNetd>(&rendered).expect("decode"),
            result
        );

        let insert = NetdToDaemon::InsertAddrs {
            id: 3,
            workspace_ip: "10.200.0.10".parse().unwrap(),
            generation: 7,
            name: "registry.npmjs.org".to_string(),
            rule: Some("npm".to_string()),
            addrs: vec!["93.184.216.34".parse().unwrap()],
            ttl_secs: 310,
        };
        let rendered = serde_json::to_string(&insert).expect("serialize");
        assert!(rendered.contains("\"msg\":\"insert_addrs\""));
        assert_eq!(
            serde_json::from_str::<NetdToDaemon>(&rendered).expect("decode"),
            insert
        );

        let rejected = NetdToDaemon::PolicyRejected {
            workspace_ip: "10.200.0.10".parse().unwrap(),
            error: "boom".to_string(),
        };
        let rendered = serde_json::to_string(&rejected).expect("serialize");
        assert_eq!(
            serde_json::from_str::<NetdToDaemon>(&rendered).expect("decode"),
            rejected
        );
    }

    #[test]
    fn handshake_observations_fill_cumulative_buckets() {
        let mut slot = ProxyHandshake {
            workspace: "10.200.0.10".parse().unwrap(),
            mode: "splice".to_string(),
            count: 0,
            sum_micros: 0,
            buckets: [0; HANDSHAKE_BUCKETS.len()],
        };
        slot.observe(0.007, 7_000);
        slot.observe(6.0, 6_000_000);
        assert_eq!(slot.count, 2);
        assert_eq!(slot.sum_micros, 6_007_000);
        // 7ms lands in every bound from 0.01 up; 6s in none.
        assert_eq!(slot.buckets, [0, 1, 1, 1, 1, 1, 1, 1]);
    }
}
