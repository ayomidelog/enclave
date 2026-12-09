use super::*;

impl Metrics {
    pub fn render(&self, gauges: Gauges) -> String {
        let mut output = String::new();
        output.push_str("# HELP enclave_up Whether the daemon is serving metrics.\n");
        output.push_str("# TYPE enclave_up gauge\nenclave_up 1\n");
        output.push_str(
            "# HELP enclave_active_workspaces Workspaces in starting or running state.\n",
        );
        output.push_str("# TYPE enclave_active_workspaces gauge\n");
        output.push_str(&format!(
            "enclave_active_workspaces {}\n",
            gauges.active_workspaces
        ));
        output.push_str("# HELP enclave_operations_in_flight Mutating operations running now.\n");
        output.push_str("# TYPE enclave_operations_in_flight gauge\n");
        output.push_str(&format!(
            "enclave_operations_in_flight {}\n",
            gauges.operations_in_flight
        ));
        output.push_str("# HELP enclave_queue_depth Requests waiting in a worker queue.\n");
        output.push_str("# TYPE enclave_queue_depth gauge\n");
        for (class, depth) in [
            ("control", &self.control_depth),
            ("transfer", &self.transfer_depth),
            ("exec", &self.exec_depth),
        ] {
            output.push_str(&format!(
                "enclave_queue_depth{{class=\"{class}\"}} {}\n",
                depth.load(Ordering::Relaxed)
            ));
        }
        output.push_str("# HELP enclave_queue_capacity Worker queue slots by class.\n");
        output.push_str("# TYPE enclave_queue_capacity gauge\n");
        for (class, capacity) in gauges.queue_capacity {
            output.push_str(&format!(
                "enclave_queue_capacity{{class=\"{class}\"}} {capacity}\n"
            ));
        }
        let project_depths = self
            .project_depths
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !project_depths.is_empty() {
            output.push_str(
                "# HELP enclave_project_queue_depth Requests waiting for one project and worker class.\n",
            );
            output.push_str("# TYPE enclave_project_queue_depth gauge\n");
            for ((project, class), depth) in &*project_depths {
                output.push_str(&format!(
                    "enclave_project_queue_depth{{project=\"{}\",class=\"{class}\"}} {depth}\n",
                    escape(project)
                ));
            }
        }
        drop(project_depths);
        let oldest: Vec<(&str, u64)> = self
            .oldest_ms()
            .into_iter()
            .filter_map(|(class, age)| age.map(|age| (class, age)))
            .collect();
        if !oldest.is_empty() {
            output.push_str(
                "# HELP enclave_queue_oldest_ms Age of the longest-waiting queued request.\n",
            );
            output.push_str("# TYPE enclave_queue_oldest_ms gauge\n");
            for (class, age) in oldest {
                output.push_str(&format!(
                    "enclave_queue_oldest_ms{{class=\"{class}\"}} {age}\n"
                ));
            }
        }
        output.push_str("# HELP enclave_audit_entries Append-only audit log entries.\n");
        output.push_str("# TYPE enclave_audit_entries gauge\n");
        output.push_str(&format!("enclave_audit_entries {}\n", gauges.audit_entries));
        output.push_str("# HELP enclave_event_buffer_events Events retained for replay.\n");
        output.push_str("# TYPE enclave_event_buffer_events gauge\n");
        output.push_str(&format!(
            "enclave_event_buffer_events {}\n",
            gauges.event_buffer_events
        ));
        if let Some(lag_ms) = gauges.reconciler_lag_ms {
            output.push_str(
                "# HELP enclave_reconciler_lag_ms Time since the last reconciler pass.\n",
            );
            output.push_str("# TYPE enclave_reconciler_lag_ms gauge\n");
            output.push_str(&format!("enclave_reconciler_lag_ms {lag_ms}\n"));
        }
        output.push_str(
            "# HELP enclave_reconciler_repairs_total Orphaned resources the reconciler repaired.\n",
        );
        output.push_str("# TYPE enclave_reconciler_repairs_total counter\n");
        output.push_str(&format!(
            "enclave_reconciler_repairs_total {}\n",
            gauges.reconciler_repairs
        ));
        if let Some(free) = gauges.disk_free_bytes {
            output.push_str(
                "# HELP enclave_disk_free_bytes Free bytes on the state directory filesystem.\n",
            );
            output.push_str("# TYPE enclave_disk_free_bytes gauge\n");
            output.push_str(&format!("enclave_disk_free_bytes {free}\n"));
        }

        let operations = self
            .operations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        output
            .push_str("# HELP enclave_operations_total Mutating operations by kind and result.\n");
        output.push_str("# TYPE enclave_operations_total counter\n");
        for (kind, stats) in &*operations {
            for (result, count) in &stats.results {
                output.push_str(&format!(
                    "enclave_operations_total{{kind=\"{}\",result=\"{}\"}} {count}\n",
                    escape(kind),
                    escape(result)
                ));
            }
        }
        output.push_str("# HELP enclave_operation_duration_seconds Operation latency by kind.\n");
        output.push_str("# TYPE enclave_operation_duration_seconds histogram\n");
        for (kind, stats) in &*operations {
            render_histogram(
                &mut output,
                "enclave_operation_duration_seconds",
                &format!("kind=\"{}\"", escape(kind)),
                &stats.latency,
            );
        }

        let plugins = self
            .plugins
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        output.push_str("# HELP enclave_plugin_calls_total Policy plugin calls by outcome.\n");
        output.push_str("# TYPE enclave_plugin_calls_total counter\n");
        for (plugin, stats) in &*plugins {
            for (outcome, count) in &stats.outcomes {
                output.push_str(&format!(
                    "enclave_plugin_calls_total{{plugin=\"{}\",outcome=\"{}\"}} {count}\n",
                    escape(plugin),
                    escape(outcome)
                ));
            }
        }
        let leases = self
            .leases
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !leases.is_empty() {
            output.push_str("# HELP enclave_lease_events_total Lease lifecycle events.\n");
            output.push_str("# TYPE enclave_lease_events_total counter\n");
            for (event, count) in &*leases {
                output.push_str(&format!(
                    "enclave_lease_events_total{{event=\"{event}\"}} {count}\n"
                ));
            }
        }
        drop(leases);
        output.push_str("# HELP enclave_plugin_call_duration_seconds Plugin call latency.\n");
        output.push_str("# TYPE enclave_plugin_call_duration_seconds summary\n");
        for (plugin, stats) in &*plugins {
            let label = format!("plugin=\"{}\"", escape(plugin));
            output.push_str(&format!(
                "enclave_plugin_call_duration_seconds_sum{{{label}}} {}\n",
                stats.duration.sum
            ));
            output.push_str(&format!(
                "enclave_plugin_call_duration_seconds_count{{{label}}} {}\n",
                stats.duration.count
            ));
        }
        drop(plugins);
        self.render_network(&mut output, &gauges);
        output
    }

    /// Network policy series. Counters accumulate at ingest; gauges
    /// arrive with the scrape. Domain names never appear as labels:
    /// per-domain data lives in the log and `summary`, not here.
    fn render_network(&self, output: &mut String, gauges: &Gauges) {
        let decisions = self
            .network_decisions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !decisions.is_empty() {
            output.push_str("# HELP enclave_network_decisions_total Policy decisions by project, workspace, tier, verdict, and reason.\n");
            output.push_str("# TYPE enclave_network_decisions_total counter\n");
            for ((project, workspace, tier, verdict, reason), count) in &*decisions {
                output.push_str(&format!(
                    "enclave_network_decisions_total{{project=\"{}\",workspace=\"{}\",tier=\"{tier}\",verdict=\"{verdict}\",reason=\"{reason}\"}} {count}\n",
                    escape(project),
                    escape(workspace),
                ));
            }
        }
        drop(decisions);
        let hits = self
            .network_rule_hits
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !hits.is_empty() {
            output.push_str(
                "# HELP enclave_network_rule_hits_total Decisions attributed to a rule.\n",
            );
            output.push_str("# TYPE enclave_network_rule_hits_total counter\n");
            for ((project, workspace, rule), count) in &*hits {
                output.push_str(&format!(
                    "enclave_network_rule_hits_total{{project=\"{}\",workspace=\"{}\",rule_id=\"{}\"}} {count}\n",
                    escape(project),
                    escape(workspace),
                    escape(rule),
                ));
            }
        }
        drop(hits);
        let dns = self
            .network_dns
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !dns.is_empty() {
            output.push_str("# HELP enclave_network_dns_queries_total DNS answers by verdict.\n");
            output.push_str("# TYPE enclave_network_dns_queries_total counter\n");
            for ((project, workspace), stats) in &*dns {
                for (result, count) in &stats.results {
                    output.push_str(&format!(
                        "enclave_network_dns_queries_total{{project=\"{}\",workspace=\"{}\",result=\"{result}\"}} {count}\n",
                        escape(project),
                        escape(workspace),
                    ));
                }
            }
            output.push_str("# HELP enclave_network_dns_latency_seconds Upstream DNS latency.\n");
            output.push_str("# TYPE enclave_network_dns_latency_seconds histogram\n");
            for ((project, workspace), stats) in &*dns {
                render_histogram(
                    output,
                    "enclave_network_dns_latency_seconds",
                    &format!(
                        "project=\"{}\",workspace=\"{}\"",
                        escape(project),
                        escape(workspace)
                    ),
                    &stats.latency,
                );
            }
        }
        drop(dns);
        let revoked = self
            .network_flows_revoked
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !revoked.is_empty() {
            output
                .push_str("# HELP enclave_network_flows_revoked_total Flows cut by revocation.\n");
            output.push_str("# TYPE enclave_network_flows_revoked_total counter\n");
            for (workspace, count) in &*revoked {
                output.push_str(&format!(
                    "enclave_network_flows_revoked_total{{workspace=\"{}\"}} {count}\n",
                    escape(workspace),
                ));
            }
        }
        drop(revoked);
        if !gauges.network_ipset.is_empty() {
            output
                .push_str("# HELP enclave_network_ipset_entries Held T1 set entries by family.\n");
            output.push_str("# TYPE enclave_network_ipset_entries gauge\n");
            for (workspace, family, entries) in &gauges.network_ipset {
                output.push_str(&format!(
                    "enclave_network_ipset_entries{{workspace=\"{}\",family=\"{family}\"}} {entries}\n",
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_lists.is_empty() {
            output.push_str("# HELP enclave_network_list_entries Installed list entries.\n");
            output.push_str("# TYPE enclave_network_list_entries gauge\n");
            for list in &gauges.network_lists {
                output.push_str(&format!(
                    "enclave_network_list_entries{{list=\"{}\"}} {}\n",
                    escape(&list.list),
                    list.entries
                ));
            }
            output.push_str(
                "# HELP enclave_network_list_age_seconds Seconds since the installed version landed.\n",
            );
            output.push_str("# TYPE enclave_network_list_age_seconds gauge\n");
            for list in &gauges.network_lists {
                if let Some(age) = list.age_secs {
                    output.push_str(&format!(
                        "enclave_network_list_age_seconds{{list=\"{}\"}} {age}\n",
                        escape(&list.list),
                    ));
                }
            }
            output.push_str("# HELP enclave_network_list_last_update_status Whether the last feed update succeeded (1) or failed (0).\n");
            output.push_str("# TYPE enclave_network_list_last_update_status gauge\n");
            for list in &gauges.network_lists {
                if let Some(ok) = list.last_update_ok {
                    output.push_str(&format!(
                        "enclave_network_list_last_update_status{{list=\"{}\"}} {}\n",
                        escape(&list.list),
                        u8::from(ok)
                    ));
                }
            }
        }
        if !gauges.network_enforcer.is_empty() {
            output.push_str(
                "# HELP enclave_network_enforcer_up Whether the enforcer serves the workspace.\n",
            );
            output.push_str("# TYPE enclave_network_enforcer_up gauge\n");
            for (workspace, up) in &gauges.network_enforcer {
                output.push_str(&format!(
                    "enclave_network_enforcer_up{{workspace=\"{}\"}} {up}\n",
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_generations.is_empty() {
            output.push_str(
                "# HELP enclave_network_policy_generation Installed policy generation.\n",
            );
            output.push_str("# TYPE enclave_network_policy_generation gauge\n");
            for (workspace, generation) in &gauges.network_generations {
                output.push_str(&format!(
                    "enclave_network_policy_generation{{workspace=\"{}\"}} {generation}\n",
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_proxy_live.is_empty() {
            output.push_str(
                "# HELP enclave_network_proxy_connections Live proxied connections by mode.\n",
            );
            output.push_str("# TYPE enclave_network_proxy_connections gauge\n");
            for (project, workspace, mode, connections) in &gauges.network_proxy_live {
                output.push_str(&format!(
                    "enclave_network_proxy_connections{{project=\"{}\",workspace=\"{}\",mode=\"{mode}\"}} {connections}\n",
                    escape(project),
                    escape(workspace),
                ));
            }
        }
        if !gauges.network_proxy_handshakes.is_empty() {
            output.push_str("# HELP enclave_network_proxy_handshake_seconds Connection-setup latency by mode.\n");
            output.push_str("# TYPE enclave_network_proxy_handshake_seconds histogram\n");
            for handshake in &gauges.network_proxy_handshakes {
                let labels = format!(
                    "project=\"{}\",workspace=\"{}\",mode=\"{}\"",
                    escape(&handshake.project),
                    escape(&handshake.workspace),
                    handshake.mode
                );
                render_buckets(
                    output,
                    "enclave_network_proxy_handshake_seconds",
                    &labels,
                    &enclave_netd::control::HANDSHAKE_BUCKETS,
                    &handshake.buckets,
                    handshake.count,
                    handshake.sum_secs,
                );
            }
        }
    }
}

/// Render a histogram collected elsewhere (netd handshake buckets),
/// with explicit bounds rather than the local [`BUCKETS`].
fn render_buckets(
    output: &mut String,
    name: &str,
    labels: &str,
    bounds: &[f64],
    buckets: &[u64],
    count: u64,
    sum: f64,
) {
    for (bound, bucket) in bounds.iter().zip(buckets.iter()) {
        output.push_str(&format!(
            "{name}_bucket{{{labels},le=\"{bound}\"}} {bucket}\n"
        ));
    }
    output.push_str(&format!("{name}_bucket{{{labels},le=\"+Inf\"}} {count}\n"));
    output.push_str(&format!("{name}_sum{{{labels}}} {sum}\n"));
    output.push_str(&format!("{name}_count{{{labels}}} {count}\n"));
}

fn render_histogram(output: &mut String, name: &str, labels: &str, histogram: &Histogram) {
    for (index, bound) in BUCKETS.iter().enumerate() {
        output.push_str(&format!(
            "{name}_bucket{{{labels},le=\"{bound}\"}} {}\n",
            histogram.buckets[index]
        ));
    }
    output.push_str(&format!(
        "{name}_bucket{{{labels},le=\"+Inf\"}} {}\n",
        histogram.count
    ));
    output.push_str(&format!("{name}_sum{{{labels}}} {}\n", histogram.sum));
    output.push_str(&format!("{name}_count{{{labels}}} {}\n", histogram.count));
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
