use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use enclave_protocol::capabilities::DaemonInfo;
use enclave_protocol::envelope::{ApiError, Envelope};
use enclave_protocol::{Capabilities, Change, Event, ExecOutput, FileEntry, Operation};
use schemars::schema_for;
use serde_json::{json, Value};

fn main() {
    let output = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "schemas/v1".to_string());
    let output = Path::new(&output);
    fs::create_dir_all(output).expect("create schema directory");

    let mut schemas = BTreeMap::new();
    schemas.insert("envelope", schema_for!(Envelope<Value>));
    schemas.insert("error", schema_for!(ApiError));
    schemas.insert("capabilities", schema_for!(Capabilities));
    schemas.insert("event", schema_for!(Event));
    schemas.insert("operation", schema_for!(Operation));
    schemas.insert("daemon", schema_for!(DaemonInfo));
    schemas.insert("change", schema_for!(Change));
    schemas.insert("file-entry", schema_for!(FileEntry));
    schemas.insert("exec-output", schema_for!(ExecOutput));
    schemas.insert(
        "sandbox-list",
        schema_for!(Vec<enclave::sandbox::SandboxListItem>),
    );
    schemas.insert(
        "sandbox-status",
        schema_for!(enclave::sandbox::SandboxStatusReport),
    );
    schemas.insert(
        "workspace-list",
        schema_for!(Vec<enclave::workspace::WorkspaceListItem>),
    );
    schemas.insert(
        "workspace-status",
        schema_for!(enclave::workspace::WorkspaceStatusReport),
    );
    schemas.insert("lease", schema_for!(enclave::wire::LeaseView));
    schemas.insert(
        "template",
        schema_for!(enclave::workspace::TemplateManifest),
    );
    schemas.insert("preflight", schema_for!(enclave::wire::PreflightCheck));

    let mut components = serde_json::Map::new();
    for (name, schema) in &schemas {
        let file = output.join(format!("{name}.schema.json"));
        write_json(&file, &serde_json::to_value(schema).expect("schema value"));
        let (root, definitions) =
            split_definitions(serde_json::to_value(schema).expect("schema value"));
        for (definition, value) in definitions {
            components.entry(definition).or_insert(value);
        }
        components.insert(display_name(name).to_string(), root);
    }

    let openapi = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Enclave Control API",
            "version": "1.0.0",
            "description": "HTTP/JSON control API served over the daemon Unix socket."
        },
        "paths": paths(),
        "components": { "schemas": components }
    });
    write_json(&output.join("openapi.json"), &openapi);
}

fn display_name(file: &str) -> &'static str {
    match file {
        "envelope" => "Envelope",
        "error" => "ApiError",
        "capabilities" => "Capabilities",
        "event" => "Event",
        "operation" => "Operation",
        "daemon" => "DaemonInfo",
        "change" => "Change",
        "file-entry" => "FileEntry",
        "exec-output" => "ExecOutput",
        "sandbox-list" => "SandboxList",
        "sandbox-status" => "SandboxStatusReport",
        "workspace-list" => "WorkspaceList",
        "workspace-status" => "WorkspaceStatusReport",
        "lease" => "LeaseView",
        "template" => "TemplateManifest",
        "preflight" => "PreflightCheck",
        _ => unreachable!(),
    }
}

fn split_definitions(mut schema: Value) -> (Value, Vec<(String, Value)>) {
    let definitions = schema
        .as_object_mut()
        .and_then(|object| object.remove("definitions"));
    let mut collected = Vec::new();
    if let Some(Value::Object(definitions)) = definitions {
        for (name, mut value) in definitions {
            rewrite_refs(&mut value);
            collected.push((name, value));
        }
    }
    rewrite_refs(&mut schema);
    (schema, collected)
}

fn rewrite_refs(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if let Some(Value::String(reference)) = object.get_mut("$ref") {
                if let Some(name) = reference.strip_prefix("#/definitions/") {
                    *reference = format!("#/components/schemas/{name}");
                }
            }
            for child in object.values_mut() {
                rewrite_refs(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_refs(item);
            }
        }
        _ => {}
    }
}

fn write_json(path: &Path, value: &Value) {
    let mut text = serde_json::to_string_pretty(value).expect("serialize schema");
    text.push('\n');
    fs::write(path, text).expect("write schema");
}

fn envelope_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/json": {
                "schema": { "$ref": "#/components/schemas/Envelope" }
            }
        }
    })
}

fn paths() -> Value {
    let mut paths = serde_json::Map::new();
    let gets = [
        ("/v1/daemon", "getDaemon"),
        ("/v1/daemon/health", "getDaemonHealth"),
        ("/v1/daemon/startup-report", "getDaemonStartupReport"),
        ("/v1/daemon/wait-ready", "waitDaemonReady"),
        ("/v1/host/preflight", "hostPreflight"),
        ("/v1/health", "healthDetailed"),
        ("/v1/health/live", "healthLive"),
        ("/v1/health/ready", "healthReady"),
        ("/v1/audit", "listAudit"),
        ("/v1/audit/export", "exportAudit"),
        ("/v1/audit/verify", "verifyAudit"),
        ("/v1/leases", "listLeases"),
        ("/v1/leases/{id}", "getLease"),
        ("/v1/templates", "listTemplates"),
        ("/v1/stats", "getDaemonStats"),
        ("/v1/plugins", "listPlugins"),
        ("/v1/plugins/keys", "listPluginKeys"),
        ("/v1/plugins/{name}", "getPlugin"),
        ("/v1/plugins/{name}/logs", "pluginLogs"),
        ("/v1/plugins/{name}/config", "pluginConfig"),
        ("/v1/projects", "listProjects"),
        ("/v1/projects/{name}", "getProject"),
        ("/v1/projects/{name}/usage", "getProjectUsage"),
        ("/v1/templates/{name}/{version}", "getTemplate"),
        ("/v1/operations", "listOperations"),
        ("/v1/operations/{id}", "getOperation"),
        ("/v1/operations/{id}/logs", "operationLogs"),
        ("/v1/events", "streamEvents"),
        ("/v1/sandboxes", "listSandboxes"),
        ("/v1/sandboxes/{sandbox}", "getSandbox"),
        ("/v1/sandboxes/{sandbox}/stats", "getSandboxStats"),
        ("/v1/sandboxes/{sandbox}/wait", "waitSandbox"),
        ("/v1/sandboxes/{sandbox}/workspaces", "listWorkspaces"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}",
            "getWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/status",
            "getWorkspaceStatus",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/stats",
            "getWorkspaceStats",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/wait",
            "waitWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/ports",
            "listPorts",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots",
            "listSnapshots",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/diff",
            "diffSnapshots",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/verify",
            "verifySnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes",
            "listProcesses",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/{pid}",
            "getProcess",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network",
            "getWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/runtime",
            "getWorkspaceRuntime",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/jobs",
            "listJobs",
        ),
        ("/v1/policy", "getPolicy"),
        ("/v1/processes", "listAllProcesses"),
        ("/v1/workspaces", "listAllWorkspaces"),
        ("/v1/sandbox-templates", "listSandboxTemplates"),
        ("/v1/network/ca", "getNetworkCa"),
        ("/v1/network/ca/status", "getNetworkCaStatus"),
        ("/v1/network/feeds", "listNetworkFeeds"),
        ("/v1/network/layers/project", "getProjectLayer"),
        ("/v1/network/layers/system", "getSystemLayer"),
        ("/v1/network/learn", "getNetworkLearn"),
        ("/v1/network/learn/generate", "generateNetworkLearn"),
        ("/v1/network/lists", "listNetworkLists"),
        ("/v1/network/lists/{name}", "getNetworkList"),
        ("/v1/network/lists/{name}/diff", "diffNetworkList"),
        ("/v1/network/log", "getNetworkLog"),
        ("/v1/network/presets", "listNetworkPresets"),
        ("/v1/network/presets/{name}", "getNetworkPreset"),
        ("/v1/network/profiles", "listNetworkProfiles"),
        ("/v1/network/profiles/{name}", "getNetworkProfile"),
        ("/v1/network/report", "getNetworkReport"),
        ("/v1/network/stats", "getNetworkStats"),
        ("/v1/network/summary", "getNetworkSummary"),
        ("/v1/operations/{id}/wait", "waitOperation"),
        ("/v1/projects/{name}/ceiling", "getProjectCeiling"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/log",
            "getWorkspaceNetworkLog",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/summary",
            "getWorkspaceNetworkSummary",
        ),
    ];
    for (path, operation_id) in gets {
        let parameters = path_parameters(path);
        paths.insert(
            path.to_string(),
            json!({
                "get": {
                    "operationId": operation_id,
                    "parameters": parameters,
                    "responses": { "200": envelope_response("Successful response") }
                }
            }),
        );
    }

    let mut daemon = paths
        .get("/v1/daemon")
        .cloned()
        .unwrap_or_else(|| json!({}));
    daemon["get"]["description"] = json!("Daemon version, protocol range, and capabilities.");
    paths.insert("/v1/daemon".to_string(), daemon);

    let puts = [
        ("/v1/projects/{name}/members/{uid}", "setProjectRole"),
        ("/v1/sandboxes/{sandbox}", "ensureSandbox"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}",
            "ensureWorkspace",
        ),
        ("/v1/policy/default", "setPolicyDefault"),
        ("/v1/network/layers/project", "setProjectLayer"),
        ("/v1/network/layers/system", "setSystemLayer"),
        ("/v1/network/profiles/{name}", "setNetworkProfile"),
        ("/v1/plugins/{name}/config", "setPluginConfig"),
        ("/v1/projects/{name}/ceiling", "setProjectCeiling"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network",
            "setWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/profile/{name}",
            "saveWorkspaceNetworkProfile",
        ),
    ];
    for (path, operation_id) in puts {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry["put"] = json!({
            "operationId": operation_id,
            "parameters": path_parameters(path),
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "type": "object" } } }
            },
            "responses": { "200": envelope_response("Converged resource") }
        });
    }

    let deletes = [
        ("/v1/projects/{name}", "removeProject"),
        ("/v1/projects/{name}/members/{uid}", "removeProjectRole"),
        ("/v1/sandboxes/{sandbox}", "deleteSandbox"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}",
            "deleteWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/ports",
            "unpublishPort",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}",
            "deleteSnapshot",
        ),
        ("/v1/leases/{id}", "releaseLease"),
        ("/v1/templates/{name}/{version}", "removeTemplate"),
        ("/v1/plugins/keys/{name}", "removePluginKey"),
        ("/v1/sandbox-templates/{name}", "removeSandboxTemplate"),
        ("/v1/network/layers/project", "clearProjectLayer"),
        ("/v1/network/layers/system", "clearSystemLayer"),
        ("/v1/network/lists/{name}", "deleteNetworkList"),
        (
            "/v1/network/lists/{name}/versions/{version}",
            "deleteNetworkListVersion",
        ),
        ("/v1/network/profiles/{name}", "deleteNetworkProfile"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/rules/{id}",
            "removeWorkspaceNetworkRule",
        ),
    ];
    for (path, operation_id) in deletes {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry["delete"] = json!({
            "operationId": operation_id,
            "parameters": path_parameters(path),
            "responses": { "200": envelope_response("Successful response") }
        });
    }

    let posts = [
        ("/v1/projects", "createProject"),
        ("/v1/project/shutdown", "shutdownProject"),
        ("/v1/plugins/install", "installPlugin"),
        ("/v1/plugins/{name}/enable", "enablePlugin"),
        ("/v1/plugins/{name}/disable", "disablePlugin"),
        ("/v1/daemon/drain", "drainDaemon"),
        ("/v1/daemon/stop", "stopDaemon"),
        ("/v1/daemon/log-level", "setLogLevel"),
        ("/v1/doctor", "runDoctor"),
        ("/v1/up", "up"),
        ("/v1/down", "down"),
        ("/v1/sandboxes/{sandbox}/start", "startSandbox"),
        ("/v1/sandboxes/{sandbox}/stop", "stopSandbox"),
        ("/v1/sandboxes/{sandbox}/pause", "pauseSandbox"),
        ("/v1/sandboxes/{sandbox}/resume", "resumeSandbox"),
        ("/v1/sandboxes/{sandbox}/resize", "resizeSandbox"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/start",
            "startWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/stop",
            "stopWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/pause",
            "pauseWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/resume",
            "resumeWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/resize",
            "resizeWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/clone",
            "cloneWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network",
            "setWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/keep",
            "keepWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec",
            "execWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec/stream",
            "streamWorkspaceExec",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/cp",
            "copyFiles",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/ports",
            "publishPort",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots",
            "createSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/restore",
            "restoreSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/{pid}/signal",
            "signalProcess",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/{pid}/kill",
            "killProcess",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/processes/kill-all",
            "killAllProcesses",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/jobs/{job}/cancel",
            "cancelJob",
        ),
        ("/v1/leases", "acquireLease"),
        ("/v1/leases/{id}/renew", "renewLease"),
        ("/v1/templates", "buildTemplate"),
        ("/v1/templates/build", "buildTemplateFile"),
        (
            "/v1/templates/{name}/{version}/instantiate",
            "instantiateTemplate",
        ),
        ("/v1/operations/{id}/cancel", "cancelOperation"),
        ("/v1/sandboxes", "createSandbox"),
        ("/v1/sandboxes/{sandbox}/workspaces", "createWorkspace"),
        ("/v1/policy/allow", "allowPolicy"),
        ("/v1/policy/deny", "denyPolicy"),
        ("/v1/policy/clear", "clearPolicy"),
        ("/v1/registry/repair", "repairRegistry"),
        ("/v1/workspaces/wipe", "wipeWorkspaces"),
        ("/v1/workspaces/start-many", "startManyWorkspaces"),
        ("/v1/sandbox-templates", "buildSandboxTemplate"),
        ("/v1/templates/import", "importTemplate"),
        ("/v1/templates/fetch", "fetchTemplate"),
        ("/v1/templates/{name}/{version}/export", "exportTemplate"),
        ("/v1/sandboxes/{sandbox}/remove", "removeSandbox"),
        ("/v1/sandboxes/{sandbox}/exec-setup", "execSandboxSetup"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/remove",
            "removeWorkspace",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/command/begin",
            "beginWorkspaceCommand",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/command/end",
            "endWorkspaceCommand",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/exec/cancel",
            "cancelWorkspaceExec",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/gc",
            "gcSnapshots",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/export",
            "exportSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/import",
            "importSnapshot",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/import-stream",
            "importSnapshotStream",
        ),
        ("/v1/sandboxes/wipe", "wipeSandboxes"),
        ("/v1/network/block", "blockNetworkTarget"),
        ("/v1/network/ca", "initNetworkCa"),
        ("/v1/network/ca/attach", "attachNetworkCa"),
        ("/v1/network/ca/detach", "detachNetworkCa"),
        ("/v1/network/ca/rotate", "rotateNetworkCa"),
        ("/v1/network/explain", "explainNetwork"),
        ("/v1/network/feeds", "setNetworkFeed"),
        ("/v1/network/lists", "createNetworkList"),
        ("/v1/network/lists/refresh", "refreshNetworkLists"),
        ("/v1/network/lists/{name}/channels", "setNetworkListChannel"),
        (
            "/v1/network/lists/{name}/entries",
            "updateNetworkListEntries",
        ),
        ("/v1/network/lists/{name}/rollback", "rollbackNetworkList"),
        (
            "/v1/network/lists/{name}/versions",
            "createNetworkListVersion",
        ),
        ("/v1/network/validate", "validateNetworkPolicy"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/explain",
            "explainWorkspaceNetwork",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/mode",
            "setWorkspaceNetworkMode",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/monitor",
            "setWorkspaceNetworkMonitor",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/profile/{name}/use",
            "useWorkspaceNetworkProfile",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/rules",
            "addWorkspaceNetworkRule",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/validate",
            "validateWorkspaceNetwork",
        ),
    ];
    for (path, operation_id) in posts {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry["post"] = json!({
            "operationId": operation_id,
            "parameters": path_parameters(path),
            "requestBody": {
                "required": false,
                "content": { "application/json": { "schema": { "type": "object" } } }
            },
            "responses": { "200": envelope_response("Successful response") }
        });
        if operation_id == "streamWorkspaceExec" {
            entry["post"]["requestBody"] = json!({
                "required": true,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "required": ["argv"],
                            "properties": {
                                "argv": {
                                    "type": "array",
                                    "items": { "type": "string" },
                                    "minItems": 1
                                },
                                "cwd": { "type": "string", "default": "/home" },
                                "pty": { "type": "boolean", "default": false },
                                "rows": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 1000,
                                    "default": 24
                                },
                                "cols": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 1000,
                                    "default": 80
                                }
                            }
                        }
                    }
                }
            });
            entry["post"]["responses"]["101"] = json!({
                "description": "Switched to enclave-stream/1 frames",
                "headers": {
                    "Upgrade": { "schema": { "type": "string" } },
                    "Enclave-Job-Id": { "schema": { "type": "string" } },
                    "Enclave-Operation-Id": { "schema": { "type": "string" } }
                }
            });
        }
    }

    let workspace_path = "/v1/sandboxes/{sandbox}/workspaces/{workspace}";
    paths.insert(
        format!("{workspace_path}/files"),
        json!({
            "get": {
                "operationId": "readFile",
                "parameters": path_parameters(&format!("{workspace_path}/files")),
                "responses": { "200": envelope_response("Successful response") }
            },
            "put": {
                "operationId": "writeFile",
                "parameters": path_parameters(&format!("{workspace_path}/files")),
                "requestBody": {
                    "required": true,
                    "content": { "application/octet-stream": { "schema": { "type": "string", "format": "binary" } } }
                },
                "responses": { "200": envelope_response("Successful response") }
            }
        }),
    );
    paths.insert(
        format!("{workspace_path}/ls"),
        json!({
            "get": {
                "operationId": "listFiles",
                "parameters": path_parameters(&format!("{workspace_path}/ls")),
                "responses": { "200": envelope_response("Successful response") }
            }
        }),
    );

    for (path, operation_id) in [
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/files/stream",
            "streamFile",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/logs/stream",
            "streamWorkspaceLogs",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/stats/stream",
            "streamWorkspaceStats",
        ),
        ("/v1/network/log/stream", "streamNetworkLog"),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/network/log/stream",
            "streamWorkspaceNetworkLog",
        ),
        (
            "/v1/sandboxes/{sandbox}/workspaces/{workspace}/snapshots/{name}/archive",
            "streamSnapshotArchive",
        ),
    ] {
        paths.insert(
            path.to_string(),
            json!({
                "get": {
                    "operationId": operation_id,
                    "parameters": path_parameters(path),
                    "responses": {
                        "101": {
                            "description": "Switched to enclave-stream/1 frames",
                            "headers": {
                                "Upgrade": { "schema": { "type": "string" } },
                                "Enclave-Operation-Id": { "schema": { "type": "string" } }
                            }
                        },
                        "200": envelope_response("An error before the upgrade")
                    }
                }
            }),
        );
    }
    paths.insert(
        "/v1/metrics".to_string(),
        json!({
            "get": {
                "operationId": "scrapeMetrics",
                "responses": {
                    "200": {
                        "description": "Prometheus text exposition",
                        "content": {
                            "text/plain": { "schema": { "type": "string" } }
                        }
                    },
                    "404": envelope_response("Metrics are disabled")
                }
            }
        }),
    );
    Value::Object(paths)
}

fn path_parameters(path: &str) -> Vec<Value> {
    let mut parameters = Vec::new();
    for name in [
        "sandbox",
        "workspace",
        "id",
        "name",
        "version",
        "pid",
        "job",
    ] {
        let marker = format!("{{{name}}}");
        if path.contains(&marker) {
            parameters.push(json!({
                "name": name,
                "in": "path",
                "required": true,
                "schema": { "type": "string" }
            }));
        }
    }
    parameters
}
