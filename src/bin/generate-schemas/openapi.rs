use super::*;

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

pub(crate) fn paths() -> Value {
    let mut paths = serde_json::Map::new();
    let gets = super::tables::gets();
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

    let puts = super::tables::puts();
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

    let deletes = super::tables::deletes();
    for (path, operation_id) in deletes {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry["delete"] = json!({
            "operationId": operation_id,
            "parameters": path_parameters(path),
            "responses": { "200": envelope_response("Successful response") }
        });
    }

    let posts = super::tables::posts();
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

    for (path, operation_id) in super::tables::streams() {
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
