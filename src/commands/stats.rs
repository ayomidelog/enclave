use std::path::Path;

use anyhow::Result;
use serde_json::json;

use crate::workspace::StatsCollection;

use super::send_managed;

pub(crate) fn run_stats(socket: &Path) -> Result<()> {
    let response = send_managed(socket, "workspace.stats.list", json!({}))?;
    if crate::commands::is_json() {
        return crate::commands::emit_json(response);
    }
    let stats: StatsCollection = serde_json::from_value(response)?;
    crate::commands::workspace::display::print_workspace_stats_table(&stats.reports)?;
    for missing in &stats.missing {
        eprintln!(
            "warning: no stats for {}/{}: {}",
            missing.sandbox_id, missing.workspace_id, missing.reason
        );
    }
    Ok(())
}
