use std::fs;
use std::path::Path;

fn main() {
    let output = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "schemas/v1/enclavefile.schema.json".to_string());
    let output = Path::new(&output);
    let schema = schemars::schema_for!(enclave::enclavefile::Enclavefile);
    let mut text = serde_json::to_string_pretty(&schema).expect("serialize Enclavefile schema");
    text.push('\n');
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent).expect("create schema directory");
    }
    fs::write(output, text).expect("write Enclavefile schema");
}
