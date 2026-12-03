//! Reading the per-process and per-cgroup numbers a stats report is built from.
//!
//! Every reader answers a question the kernel can be asked about a pid or a
//! cgroup directory, and every one of them is best effort at the call site: a
//! process that exited between the registry read and the read here is a normal
//! race, not a failure, so callers take `Ok` values and ignore errors.
//!
//! Nothing here sleeps. CPU percentage is a delta over cgroup usage between
//! calls, with the baseline kept beside the other live daemon state, because a
//! sleep on the sampling path would put request latency in the stats budget.
//! The I/O numbers come from the cgroup when one exists, because the cgroup holds
//! every process in the workspace tree while `/proc/<pid>/io` holds only the
//! runtime leader. The process file is the fallback for a workspace whose runtime
//! is outside a cgroup.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

/// The resident size and thread count of one process.
#[derive(Debug, Clone, Default)]
pub(super) struct ProcStatusMetrics {
    pub(super) vm_rss_kb: Option<u64>,
    pub(super) threads: Option<u64>,
}

/// Bytes moved by the workspace's own network interfaces.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct NetworkStats {
    pub(super) rx_bytes: u64,
    pub(super) tx_bytes: u64,
}

/// Bytes and operations of the workspace's processes.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct IoStats {
    pub(super) read_bytes: u64,
    pub(super) write_bytes: u64,
    pub(super) read_iops: u64,
    pub(super) write_iops: u64,
    pub(super) has_iops: bool,
}

/// Accumulated and throttled CPU time of a cgroup.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct CpuStat {
    pub(super) usage_usec: Option<u64>,
    pub(super) throttled_usec: Option<u64>,
}

/// The memory details beyond the current charge.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct MemoryDetails {
    pub(super) peak_bytes: Option<u64>,
    pub(super) swap_bytes: Option<u64>,
    pub(super) oom_kills: Option<u64>,
}

pub(super) fn read_proc_status(pid: u32) -> Result<ProcStatusMetrics> {
    let status_path = format!("/proc/{pid}/status");
    let raw = fs::read_to_string(&status_path)
        .with_context(|| format!("failed to read {}", status_path))?;
    let mut metrics = ProcStatusMetrics::default();
    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            metrics.vm_rss_kb = value.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(value) = line.strip_prefix("Threads:") {
            metrics.threads = value.trim().parse::<u64>().ok();
        }
    }
    Ok(metrics)
}

/// Sum the traffic of every non-loopback interface in the workspace netns.
pub(super) fn read_network_stats(pid: u32) -> Result<NetworkStats> {
    let raw = fs::read_to_string(format!("/proc/{pid}/net/dev"))
        .with_context(|| format!("failed to read /proc/{pid}/net/dev"))?;
    let mut stats = NetworkStats::default();
    // The first two lines are the header, and the interface name and counters
    // are separated by a colon.
    for line in raw.lines().skip(2) {
        let mut parts = line.split(':');
        let interface = parts.next().map(str::trim).unwrap_or_default();
        if interface.is_empty() || interface == "lo" {
            continue;
        }
        let Some(values) = parts.next() else {
            continue;
        };
        let columns: Vec<&str> = values.split_whitespace().collect();
        // The counters are positional in the kernel's format: receive bytes
        // first, transmit bytes eighth.
        if columns.len() < 16 {
            continue;
        }
        stats.rx_bytes = stats
            .rx_bytes
            .saturating_add(columns[0].parse::<u64>().unwrap_or(0));
        stats.tx_bytes = stats
            .tx_bytes
            .saturating_add(columns[8].parse::<u64>().unwrap_or(0));
    }
    Ok(stats)
}

/// Sum the I/O of every device in a cgroup, which covers the whole tree.
pub(super) fn read_cgroup_io_stats(path: &Path) -> Result<IoStats> {
    let raw = fs::read_to_string(path.join("io.stat"))
        .with_context(|| format!("failed to read {}", path.join("io.stat").display()))?;
    let mut stats = IoStats {
        has_iops: true,
        ..IoStats::default()
    };
    for line in raw.lines() {
        // Each line starts with the device numbers, which are not what is
        // summed here.
        for field in line.split_whitespace().skip(1) {
            if let Some(value) = field.strip_prefix("rbytes=") {
                stats.read_bytes = stats.read_bytes.saturating_add(value.parse::<u64>()?);
            } else if let Some(value) = field.strip_prefix("wbytes=") {
                stats.write_bytes = stats.write_bytes.saturating_add(value.parse::<u64>()?);
            } else if let Some(value) = field.strip_prefix("rios=") {
                stats.read_iops = stats.read_iops.saturating_add(value.parse::<u64>()?);
            } else if let Some(value) = field.strip_prefix("wios=") {
                stats.write_iops = stats.write_iops.saturating_add(value.parse::<u64>()?);
            }
        }
    }
    Ok(stats)
}

/// Accumulated and throttled CPU time from a cgroup's cpu.stat.
pub(super) fn read_cpu_stat(path: &Path) -> CpuStat {
    let mut stat = CpuStat::default();
    let Ok(raw) = fs::read_to_string(path.join("cpu.stat")) else {
        return stat;
    };
    for line in raw.lines() {
        let mut words = line.split_whitespace();
        let (Some(name), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        let Ok(value) = value.parse::<u64>() else {
            continue;
        };
        match name {
            "usage_usec" => stat.usage_usec = Some(value),
            "throttled_usec" => stat.throttled_usec = Some(value),
            _ => {}
        }
    }
    stat
}

/// Peak charge, swap charge, and OOM kills from a cgroup.
pub(super) fn read_memory_details(path: &Path) -> MemoryDetails {
    let mut details = MemoryDetails::default();
    if let Ok(raw) = fs::read_to_string(path.join("memory.peak")) {
        details.peak_bytes = raw.trim().parse::<u64>().ok();
    }
    if let Ok(raw) = fs::read_to_string(path.join("memory.swap.current")) {
        details.swap_bytes = raw.trim().parse::<u64>().ok();
    }
    if let Ok(raw) = fs::read_to_string(path.join("memory.events")) {
        details.oom_kills = raw.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (Some("oom_kill"), Some(value)) => value.parse::<u64>().ok(),
                _ => None,
            }
        });
    }
    details
}

/// Count this pid's network-namespace TCP sockets from its socket tables.
pub(super) fn count_connections(pid: u32) -> Option<u64> {
    let mut connections = 0;
    let mut found = false;
    for file in ["tcp", "tcp6"] {
        let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/net/{file}")) else {
            continue;
        };
        // The first line is the header; every line after it is one socket.
        if raw.lines().next().is_none() {
            continue;
        }
        found = true;
        connections += raw.lines().count().saturating_sub(1) as u64;
    }
    found.then_some(connections)
}

/// Count distinct processes in a cgroup from its thread list.
///
/// Reading cgroup.procs keeps the walk proportional to this workspace's own
/// threads instead of every process on the host, which is what keeps sampling
/// cost per workspace instead of per host.
pub(super) fn count_cgroup_processes(path: &Path) -> Option<usize> {
    let raw = fs::read_to_string(path.join("cgroup.procs")).ok()?;
    let mut groups = std::collections::BTreeSet::new();
    for tid in raw.split_whitespace() {
        let status = fs::read_to_string(format!("/proc/{tid}/status")).unwrap_or_default();
        let tgid = status
            .lines()
            .find_map(|line| line.strip_prefix("Tgid:"))
            .and_then(|value| value.trim().parse::<u32>().ok());
        // A thread that exited mid-walk still proves its process was here a
        // moment ago, so it counts under its own id rather than vanishing.
        groups.insert(tgid.unwrap_or_else(|| tid.parse::<u32>().unwrap_or(0)));
    }
    Some(groups.len())
}

/// The I/O of one process, used when the workspace has no cgroup.
pub(super) fn read_proc_io_stats(pid: u32) -> Result<IoStats> {
    let raw = fs::read_to_string(format!("/proc/{pid}/io"))
        .with_context(|| format!("failed to read /proc/{pid}/io"))?;
    let mut stats = IoStats::default();
    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("read_bytes:") {
            stats.read_bytes = value.trim().parse::<u64>()?;
        } else if let Some(value) = line.strip_prefix("write_bytes:") {
            stats.write_bytes = value.trim().parse::<u64>()?;
        }
    }
    Ok(stats)
}

/// Turn a cgroup limit file into a number, where `max` means unlimited.
pub(super) fn parse_limit_value(raw: Option<&str>) -> Option<u64> {
    let raw = raw?.trim();
    if raw.is_empty() || raw == "max" {
        return None;
    }
    raw.parse::<u64>().ok()
}
