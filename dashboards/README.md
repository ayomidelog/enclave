# Dashboards and alerts

Reference observability for the Enclave daemon: a Grafana overview dashboard and a Prometheus alert rules file. Both query only series the daemon renders on `GET /v1/metrics` when started with `--metrics-enabled`.

## Wiring

```yaml
# prometheus.yml
scrape_configs:
  - job_name: enclave
    static_configs:
      - targets: ["127.0.0.1:9090"] # a textfile or gateway proxying /v1/metrics
rule_files:
  - /etc/prometheus/enclave-alerts.yml
```

The metrics endpoint lives on the daemon Unix socket, not TCP, so scrape it through a small exporter or `socat` bridge that forwards `GET /v1/metrics`. Import `enclave-overview.json` into Grafana and load `alerts.yml` with `rule_files`.

## Alerts

| Alert | Meaning | First look |
|---|---|---|
| EnclaveWedgeSuspected (critical) | A request waited over 60s, twice the daemon's own wedge deadline | `enclave doctor`, queue-depth panels |
| EnclaveCleanupIncomplete (warning) | No reconciler pass for 15m (3x the 5m interval) | Daemon log, `enclave_reconciler_repairs_total` |
| EnclaveQueueSaturating (warning) | Any class past 75% of `enclave_queue_capacity` | `enclave_project_queue_depth` by project |
| EnclaveDiskLow / EnclaveDiskCritical | Under 5 GB / 1 GB free (decimal, as alerted) on the state filesystem | Snapshots, rootfs images, audit segments |
| EnclaveLeaseChurnHigh (warning) | Lease events sustained above 10/s for 10m | `enclave_lease_events_total` by event |

Thresholds are starting points for a single host; scale disk bytes with the state filesystem and lease churn with client count. Per-project usage for chargeback comes from `GET /v1/projects/{name}/usage` (and its 30-day history at `/usage/history`), not from these series.
