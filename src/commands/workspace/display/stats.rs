//! The live workspace stats table.

use super::format::{
    format_cpu_limit, format_optional_bytes, format_percent, workspace_status_label,
};
use anyhow::Result;

use crate::commands::table::column_width;

use super::*;

pub(in crate::commands::workspace) fn print_workspace_stats(status: &WorkspaceStatsReport) {
    println!("sandbox: {}", status.sandbox_id);
    println!("workspace: {}", status.name);
    println!("workspace_id: {}", status.id);
    println!("status: {}", workspace_status_label(&status.status));
    println!(
        "pid: {}",
        status
            .pid
            .map_or_else(|| "unavailable".to_string(), |v| v.to_string())
    );
    println!(
        "cpu: {}",
        status
            .cpu
            .percent
            .map(format_percent)
            .unwrap_or_else(|| "unavailable".to_string())
    );
    println!("cpu_limit: {}", format_cpu_limit(status.cpu.limit_percent));
    println!(
        "memory: {} / {}",
        format_optional_bytes(status.memory.current_bytes),
        format_optional_bytes(status.memory.limit_bytes)
    );
    println!(
        "memory_percent: {}",
        memory_percent(status)
            .map(format_percent)
            .unwrap_or_else(|| "unlimited".to_string())
    );
    println!(
        "network_io: rx={} tx={}",
        format_optional_bytes(status.network.rx_bytes),
        format_optional_bytes(status.network.tx_bytes)
    );
    println!(
        "block_io: read={} write={}",
        format_optional_bytes(status.io.read_bytes),
        format_optional_bytes(status.io.write_bytes)
    );
    println!("disk: {}", format_optional_bytes(status.disk.used_bytes));
    println!("process_count: {}", status.pids.process_count);
    println!(
        "task_count: {}",
        status
            .pids
            .task_count
            .map_or_else(|| "unavailable".to_string(), |v| v.to_string())
    );
    println!(
        "task_limit: {}",
        status
            .pids
            .limit
            .map_or_else(|| "unlimited".to_string(), |v| v.to_string())
    );
}

fn memory_percent(status: &WorkspaceStatsReport) -> Option<f64> {
    match (status.memory.current_bytes, status.memory.limit_bytes) {
        (Some(usage), Some(limit)) if limit > 0 => Some(usage as f64 / limit as f64 * 100.0),
        _ => None,
    }
}

pub(crate) fn print_workspace_stats_table(stats: &[WorkspaceStatsReport]) -> Result<()> {
    if stats.is_empty() {
        println!("no running workspaces");
        return Ok(());
    }

    let sandbox_width = column_width(stats, |s| s.sandbox_id.len(), "SANDBOX".len());
    let workspace_width = column_width(stats, |s| s.name.len(), "WORKSPACE".len());
    let cpu_width = column_width(
        stats,
        |s| {
            s.cpu
                .percent
                .map(format_percent)
                .unwrap_or_else(|| "n/a".to_string())
                .len()
        },
        "CPU %".len(),
    );
    let mem_width = column_width(
        stats,
        |s| {
            format!(
                "{} / {}",
                format_optional_bytes(s.memory.current_bytes),
                format_optional_bytes(s.memory.limit_bytes)
            )
            .len()
        },
        "MEM USAGE / LIMIT".len(),
    );
    let mem_pct_width = column_width(
        stats,
        |s| {
            memory_percent(s)
                .map(format_percent)
                .unwrap_or_else(|| "n/a".to_string())
                .len()
        },
        "MEM %".len(),
    );
    let net_width = column_width(
        stats,
        |s| {
            format!(
                "{} / {}",
                format_optional_bytes(s.network.rx_bytes),
                format_optional_bytes(s.network.tx_bytes)
            )
            .len()
        },
        "NET I/O".len(),
    );
    let block_width = column_width(
        stats,
        |s| {
            format!(
                "{} / {}",
                format_optional_bytes(s.io.read_bytes),
                format_optional_bytes(s.io.write_bytes)
            )
            .len()
        },
        "BLOCK I/O".len(),
    );
    let process_width = column_width(
        stats,
        |s| s.pids.process_count.to_string().len(),
        "PROCESSES".len(),
    );
    let task_width = column_width(
        stats,
        |s| {
            format!(
                "{} / {}",
                s.pids
                    .task_count
                    .map_or_else(|| "n/a".to_string(), |v| v.to_string()),
                s.pids
                    .limit
                    .map_or_else(|| "∞".to_string(), |v| v.to_string())
            )
            .len()
        },
        "TASKS".len(),
    );

    println!(
        "{:<sandbox_width$} {:<workspace_width$} {:>cpu_width$} {:>mem_width$} {:>mem_pct_width$} {:>net_width$} {:>block_width$} {:>process_width$} {:>task_width$}",
        "SANDBOX",
        "WORKSPACE",
        "CPU %",
        "MEM USAGE / LIMIT",
        "MEM %",
        "NET I/O",
        "BLOCK I/O",
        "PROCESSES",
        "TASKS"
    );
    for stat in stats {
        println!(
            "{:<sandbox_width$} {:<workspace_width$} {:>cpu_width$} {:>mem_width$} {:>mem_pct_width$} {:>net_width$} {:>block_width$} {:>process_width$} {:>task_width$}",
            stat.sandbox_id,
            stat.name,
            stat.cpu.percent
                .map(format_percent)
                .unwrap_or_else(|| "n/a".to_string()),
            format!(
                "{} / {}",
                format_optional_bytes(stat.memory.current_bytes),
                format_optional_bytes(stat.memory.limit_bytes)
            ),
            memory_percent(stat)
                .map(format_percent)
                .unwrap_or_else(|| "n/a".to_string()),
            format!(
                "{} / {}",
                format_optional_bytes(stat.network.rx_bytes),
                format_optional_bytes(stat.network.tx_bytes)
            ),
            format!(
                "{} / {}",
                format_optional_bytes(stat.io.read_bytes),
                format_optional_bytes(stat.io.write_bytes)
            ),
            stat.pids.process_count,
            format!(
                "{} / {}",
                stat.pids.task_count
                    .map_or_else(|| "n/a".to_string(), |v| v.to_string()),
                stat.pids.limit
                    .map_or_else(|| "∞".to_string(), |v| v.to_string())
            ),
        );
    }
    Ok(())
}
