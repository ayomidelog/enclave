//! Watching workspace cgroups for resource limit events.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use serde_json::json;

use crate::workspace::WorkspaceMetadata;

use super::events::EventBroker;

#[derive(Debug, Default, Clone, Copy)]
struct Counters {
    memory_oom: u64,
    memory_oom_kill: u64,
    pids_max: u64,
}

#[derive(Default)]
pub(crate) struct ResourceLimitTracker {
    seen: Mutex<HashMap<String, Counters>>,
}

impl ResourceLimitTracker {
    pub(crate) fn observe(
        &self,
        broker: &EventBroker,
        project: &str,
        workspace: &WorkspaceMetadata,
    ) {
        let Some(path) =
            crate::workspace::existing_workspace_cgroup_path(&workspace.sandbox_id, &workspace.id)
        else {
            return;
        };
        self.observe_at(
            broker,
            project,
            &workspace.sandbox_id,
            &workspace.id,
            Path::new(&path),
        );
    }

    fn observe_at(
        &self,
        broker: &EventBroker,
        project: &str,
        sandbox_id: &str,
        workspace_id: &str,
        path: &Path,
    ) {
        let counters = read_counters(path);
        let previous = {
            let mut seen = self.seen.lock().unwrap_or_else(|error| error.into_inner());
            match seen.get(workspace_id).copied() {
                Some(previous) => {
                    seen.insert(workspace_id.to_string(), counters);
                    Some(previous)
                }
                None => {
                    seen.insert(workspace_id.to_string(), counters);
                    None
                }
            }
        };
        let Some(previous) = previous else {
            return;
        };
        let memory_limit = read_value(path, "memory.max");
        let memory_current = read_value(path, "memory.current");
        for (reason, before, after) in [
            ("oom", previous.memory_oom, counters.memory_oom),
            (
                "oom_kill",
                previous.memory_oom_kill,
                counters.memory_oom_kill,
            ),
        ] {
            if after > before {
                broker.publish_in(
                    project,
                    enclave_protocol::EventType::ResourceLimitHit,
                    Some(sandbox_id.to_string()),
                    Some(workspace_id.to_string()),
                    None,
                    json!({
                        "resource": "memory",
                        "reason": reason,
                        "count": after - before,
                        "limit": memory_limit,
                        "used": memory_current,
                    }),
                );
            }
        }
        if counters.pids_max > previous.pids_max {
            broker.publish_in(
                project,
                enclave_protocol::EventType::ResourceLimitHit,
                Some(sandbox_id.to_string()),
                Some(workspace_id.to_string()),
                None,
                json!({
                    "resource": "pids",
                    "reason": "max",
                    "count": counters.pids_max - previous.pids_max,
                    "limit": read_value(path, "pids.max"),
                    "used": read_value(path, "pids.current"),
                }),
            );
        }
    }
}

fn read_counters(path: &Path) -> Counters {
    Counters {
        memory_oom: read_event(&path.join("memory.events"), "oom"),
        memory_oom_kill: read_event(&path.join("memory.events"), "oom_kill"),
        pids_max: read_event(&path.join("pids.events"), "max"),
    }
}

fn read_event(path: &Path, name: &str) -> u64 {
    let Ok(text) = fs::read_to_string(path) else {
        return 0;
    };
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(' ')?;
            if key != name {
                return None;
            }
            value.trim().parse::<u64>().ok()
        })
        .unwrap_or(0)
}

fn read_value(path: &Path, name: &str) -> serde_json::Value {
    fs::read_to_string(path.join(name))
        .ok()
        .map(|value| serde_json::Value::String(value.trim().to_string()))
        .unwrap_or(serde_json::Value::Null)
}

#[cfg(test)]
#[path = "../../tests/src/daemon/resource_limits.rs"]
mod tests;
