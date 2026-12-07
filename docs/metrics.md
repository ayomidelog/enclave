# Metrics

The daemon can serve a Prometheus text endpoint on `GET /v1/metrics`. It is disabled by default. Enable it for one daemon with `--metrics-enabled` or for every daemon started from a config file with `metrics_enabled = true`:

```bash
sudo enclave daemon start --metrics-enabled
curl --unix-socket /run/enclave/manager.sock http://enclave/v1/metrics
```

When disabled, the endpoint returns `PATH_NOT_FOUND` with a hint naming the switch. When enabled, it uses the same socket policy as other read-only daemon requests: the caller needs socket access and a policy grant for `daemon.health`.

## Metric names

| Metric | Type | Labels | Meaning |
|--------|------|--------|---------|
| `enclave_up` | gauge | | Always `1` while the endpoint is served. |
| `enclave_active_workspaces` | gauge | | Workspaces in `starting` or `running` state. |
| `enclave_operations_in_flight` | gauge | | Mutating control operations running now. |
| `enclave_queue_depth` | gauge | `class="control"\|"transfer"\|"exec"` | Requests waiting in each worker queue. |
| `enclave_project_queue_depth` | gauge | `project`, `class="control"\|"transfer"\|"exec"` | Requests waiting for one project in one worker class. |
| `enclave_audit_entries` | gauge | | Entries appended to the audit log. |
| `enclave_event_buffer_events` | gauge | | Events retained for SSE replay. |
| `enclave_operations_total` | counter | `kind`, `result="succeeded"\|"failed"\|"cancelled"` | Completed mutating control operations. |
| `enclave_operation_duration_seconds` | histogram | `kind`, `le` | Operation latency in seconds. |
| `enclave_plugin_calls_total` | counter | `plugin`, `outcome="allow"\|"deny"\|"error"\|"open"\|"cancelled"` | Policy plugin calls. |
| `enclave_plugin_call_duration_seconds` | summary (`_sum`, `_count`) | `plugin` | Policy plugin call latency. |

Operation labels use the control action, such as `workspace.start`,
`workspace.ensure`, or `sandbox.destroy`. Histograms use the buckets `0.005`,
`0.01`, `0.025`, `0.05`, `0.1`, `0.5`, `1`, and `5` seconds plus `+Inf`.
Idempotent replays are not counted as new operations, and scraping does not count as an operation.

Counters are in memory and reset when the daemon restarts. They are not a replacement for the audit log or operation journal.
