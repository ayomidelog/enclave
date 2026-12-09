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
    schemas.insert(
        "usage-history",
        schema_for!(Vec<enclave::wire::UsageBucket>),
    );
    schemas.insert("services", schema_for!(Vec<enclave::wire::ServiceEntry>));
    schemas.insert("mesh-links", schema_for!(Vec<enclave::wire::MeshLink>));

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

mod openapi;
mod schemas;
mod tables;

use openapi::paths;
use schemas::{display_name, split_definitions, write_json};
