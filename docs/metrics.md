# Metrics

The daemon can serve a Prometheus text endpoint on `GET /v1/metrics`. It is disabled by default. Enable it for one daemon with `--metrics-enabled` or for every daemon started from a config file with `metrics_enabled = true`:

```bash
sudo enclave daemon start --metrics-enabled
curl --unix-socket /run/enclave/manager.sock http://enclave/v1/metrics
```

When disabled, the endpoint returns `PATH_NOT_FOUND` with a hint naming the switch. When enabled, it requires the `plugin.list` policy action and is only available in the default project; other projects get `PROJECT_FORBIDDEN`.

## Metric names

| Metric | Type | Labels | Meaning |
|--------|------|--------|---------|
| `enclave_up` | gauge | | Always `1` while the endpoint is served. |
| `enclave_active_workspaces` | gauge | | Workspaces in `starting`, `running`, or `paused` state. |
| `enclave_operations_in_flight` | gauge | | Mutating control operations running now. |
| `enclave_queue_depth` | gauge | `class="control"\|"transfer"\|"exec"` | Requests waiting in each worker queue. |
| `enclave_queue_capacity` | gauge | `class="control"\|"transfer"\|"exec"` | Worker queue slots by class. |
| `enclave_queue_oldest_ms` | gauge | `class` | Age of the longest-waiting queued request; only for non-empty queues. |
| `enclave_project_queue_depth` | gauge | `project`, `class="control"\|"transfer"\|"exec"` | Requests waiting for one project in one worker class; only for projects with queued work. |
| `enclave_audit_entries` | gauge | | Entries appended to the audit log. |
| `enclave_event_buffer_events` | gauge | | Events retained for SSE replay. |
| `enclave_reconciler_lag_ms` | gauge | | Time since the last reconciler pass; only when a pass has run. |
| `enclave_reconciler_repairs_total` | counter | | Orphaned resources the reconciler repaired. |
| `enclave_disk_free_bytes` | gauge | | Free bytes on the state-dir filesystem; only when the stat succeeds. |
| `enclave_operations_total` | counter | `kind`, `result="succeeded"\|"failed"\|"cancelled"` | Completed mutating control operations. |
| `enclave_operation_duration_seconds` | histogram | `kind`, `le` | Operation latency in seconds. |
| `enclave_plugin_calls_total` | counter | `plugin`, `outcome="allow"\|"deny"\|"error"\|"open"\|"cancelled"\|"post"\|"sink"` | Policy plugin calls. |
| `enclave_plugin_call_duration_seconds` | summary (`_sum`, `_count`) | `plugin` | Policy plugin call latency. |
| `enclave_lease_events_total` | counter | `event` | Lease lifecycle events; only after the first event. |
| `enclave_network_decisions_total` | counter | `project`, `workspace`, `tier`, `verdict`, `reason` | Policy decisions; only once decisions exist. |
| `enclave_network_rule_hits_total` | counter | `project`, `workspace`, `rule_id` | Decisions attributed to a rule. |
| `enclave_network_dns_queries_total` | counter | `project`, `workspace`, `result` | DNS answers by verdict. |
| `enclave_network_dns_latency_seconds` | histogram | `project`, `workspace`, `le` | Upstream DNS latency. |
| `enclave_network_flows_revoked_total` | counter | `workspace` | Flows cut by revocation. |
| `enclave_network_ipset_entries` | gauge | `workspace`, `family` | Held T1 set entries by family. |
| `enclave_network_list_entries` | gauge | `list` | Installed list entries. |
| `enclave_network_list_age_seconds` | gauge | `list` | Seconds since the installed version landed. |
| `enclave_network_list_last_update_status` | gauge | `list` | Whether the last feed update succeeded (1) or failed (0). |
| `enclave_network_enforcer_up` | gauge | `workspace` | Whether the enforcer serves the workspace. |
| `enclave_network_policy_generation` | gauge | `workspace` | Installed policy generation. |
| `enclave_network_proxy_connections` | gauge | `project`, `workspace`, `mode` | Live proxied connections by mode. |
| `enclave_network_proxy_handshake_seconds` | histogram | `project`, `workspace`, `mode`, `le` | Connection-setup latency by mode. |

Operation labels use the control action, such as `workspace.start`, `workspace.ensure`, or `sandbox.destroy`. Histograms use the buckets `0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.5`, `1`, and `5` seconds plus `+Inf`. Idempotent replays are not counted as new operations, and scraping does not count as an operation. Series marked conditional above are omitted entirely until they have data, and domain names never appear as labels: per-domain data lives in the log and `summary`, not here.

Counters are in memory and reset when the daemon restarts. They are not a replacement for the audit log or operation journal.
