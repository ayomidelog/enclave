use super::*;

pub(crate) fn display_name(file: &str) -> &'static str {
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
        "usage-history" => "UsageHistory",
        "services" => "Services",
        "mesh-links" => "MeshLinks",
        _ => unreachable!(),
    }
}

pub(crate) fn split_definitions(mut schema: Value) -> (Value, Vec<(String, Value)>) {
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

pub(crate) fn write_json(path: &Path, value: &Value) {
    let mut text = serde_json::to_string_pretty(value).expect("serialize schema");
    text.push('\n');
    fs::write(path, text).expect("write schema");
}
