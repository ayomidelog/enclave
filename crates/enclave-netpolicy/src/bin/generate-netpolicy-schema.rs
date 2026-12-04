use std::fs;
use std::path::Path;

use enclave_netpolicy::compiler::{CompileReport, RawPolicyBundle};
use enclave_netpolicy::decide::Decision;
use schemars::schema_for;

fn main() {
    let output = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "schemas/v1".to_string());
    let output = Path::new(&output);
    fs::create_dir_all(output).expect("create schema directory");
    write_schema(
        &output.join("netpolicy.schema.json"),
        &schema_for!(RawPolicyBundle),
    );
    write_schema(
        &output.join("netpolicy-decision.schema.json"),
        &schema_for!(Decision),
    );
    write_schema(
        &output.join("netpolicy-report.schema.json"),
        &schema_for!(CompileReport),
    );
}

fn write_schema(path: &Path, schema: &schemars::schema::RootSchema) {
    let mut text = serde_json::to_string_pretty(schema).expect("serialize schema");
    text.push('\n');
    fs::write(path, text).expect("write schema");
}
