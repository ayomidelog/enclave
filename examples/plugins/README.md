# Reference plugins

Each directory is a complete, installable plugin: copy it to `/etc/enclave/plugins.d/<name>` and adjust the paths in its `plugin.toml`.

| Directory | Kind | What it does |
|---|---|---|
| `policy-deny-list` | policy | Denies workspaces by name (shell, oneshot). |
| `auth-env-file` | auth | Serves github/npm tokens from a JSON file. |
| `auth-vault` | auth | Serves provider tokens from Vault KV secrets. |
| `sink-file` | sink | Appends audit entries and events to JSONL. |
| `sink-syslog` | sink | Forwards audit entries and events to syslog. |
| `sink-otlp` | sink | Exports audit entries and events as OTLP/HTTP logs. |
| `store-s3` | store | Archives snapshot/template trees to S3-compatible storage. |
| `bootstrap-oci` | bootstrap | Unpacks an OCI image into a cached rootfs. |
| `template` | policy | Skeleton long-lived plugin to copy for new work. |

Secret-bearing plugins read their credentials from `/etc/enclave/plugin-secrets/` (mode 0600); every path accepts an `ENCLAVE_PLUGIN_SECRETS_FILE` override for testing. The sink endpoint (OTLP) and Vault/S3 connection details live in the same directory.

`tests/plugin_examples.rs` speaks JSON-RPC to every example over stdio and asserts the protocol shapes, including error paths; the networked examples run against in-test stub servers.
