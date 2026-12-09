use super::*;

fn example() -> &'static str {
    r#"
[template]
name = "node-20"
version = "1.3.0"
description = "Node 20 + pnpm"
extends = "base-dev@^1"

[template.workspace]
limits = { memory_mb = 1024, disk_mb = 4096, cpu_percent = 100, max_procs = 256 }
lifecycle = { idle_stop_after_secs = 900 }
env = { NODE_ENV = "development" }
network = { preset = "loopback-only" }
setup = ["corepack enable", "pnpm config set store-dir /home/.pnpm-store"]
seed = { from_snapshot = "node-20-warm@1.0.0" }
"#
}

#[test]
fn parses_the_declarative_template_shape() {
    let spec = TemplateSpec::parse(example()).expect("template");
    assert_eq!(spec.name, "node-20");
    assert_eq!(spec.version, "1.3.0");
    assert_eq!(spec.extends.as_deref(), Some("base-dev@^1"));
    assert_eq!(spec.workspace.limits.memory_mb, Some(1024));
    assert_eq!(spec.workspace.lifecycle.idle_stop_after_secs, Some(900));
    assert_eq!(
        spec.workspace.env.get("NODE_ENV").map(String::as_str),
        Some("development")
    );
    assert_eq!(spec.workspace.setup.len(), 2);
    assert_eq!(
        spec.workspace
            .seed
            .as_ref()
            .map(|seed| seed.from_snapshot.as_str()),
        Some("node-20-warm@1.0.0")
    );
    let limits = spec.to_limits();
    assert_eq!(limits.memory_bytes, Some(1024 * 1024 * 1024));
    assert_eq!(limits.disk_bytes, Some(4096 * 1024 * 1024));
    assert_eq!(limits.max_processes, Some(256));
}

#[test]
fn rejects_unknown_and_unsafe_fields() {
    let unknown = example().replace("description =", "extra = 1\ndescription =");
    assert!(TemplateSpec::parse(&unknown).is_err());
    let version = example().replace("version = \"1.3.0\"", "version = \"latest\"");
    assert!(TemplateSpec::parse(&version).is_err());
    let env = example().replace("NODE_ENV =", "NODE-ENV =");
    assert!(TemplateSpec::parse(&env).is_err());
    let setup = example().replace("setup = [\"corepack enable\"", "setup = [\"\"");
    assert!(TemplateSpec::parse(&setup).is_err());
    let seed = example().replace("node-20-warm@1.0.0", "../escape");
    assert!(TemplateSpec::parse(&seed).is_err());
}

#[test]
fn merges_child_fields_over_a_base() {
    let base = TemplateSpec::parse(
        r#"
[template]
name = "base"
version = "1.0.0"

[template.workspace]
limits = { memory_mb = 512, disk_mb = 2048 }
env = { BASE = "1", SHARED = "base" }
setup = ["base-setup"]
"#,
    )
    .expect("base");
    let child = TemplateSpec::parse(
        r#"
[template]
name = "child"
version = "1.1.0"

[template.workspace]
limits = { memory_mb = 1024 }
env = { CHILD = "1", SHARED = "child" }
setup = ["child-setup"]
"#,
    )
    .expect("child");
    let merged = TemplateSpec::merge(&base, &child).expect("merge");
    assert_eq!(merged.name, "child");
    assert_eq!(merged.workspace.limits.memory_mb, Some(1024));
    assert_eq!(merged.workspace.limits.disk_mb, Some(2048));
    assert_eq!(
        merged.workspace.env.get("SHARED").map(String::as_str),
        Some("child")
    );
    assert_eq!(
        merged.workspace.env.get("BASE").map(String::as_str),
        Some("1")
    );
    assert_eq!(merged.workspace.setup, vec!["base-setup", "child-setup"]);
}

#[test]
fn resolves_the_highest_matching_semver() {
    let versions = vec![
        "1.0.0".to_string(),
        "1.3.0".to_string(),
        "1.10.0".to_string(),
        "2.0.0".to_string(),
        "not-semver".to_string(),
    ];
    let (name, requirement) = parse_template_ref("node-20@^1").expect("reference");
    assert_eq!(name, "node-20");
    assert_eq!(
        resolve_version(&versions, &requirement).as_deref(),
        Some("1.10.0")
    );
    let (_, exact) = parse_template_ref("node-20@=1.3.0").expect("exact");
    assert_eq!(resolve_version(&versions, &exact).as_deref(), Some("1.3.0"));
    let (_, missing) = parse_template_ref("node-20@^3").expect("missing");
    assert_eq!(resolve_version(&versions, &missing), None);
}

#[test]
fn params_declare_typed_variables_with_defaults() {
    let spec = TemplateSpec::parse(
        r#"
[template]
name = "node"
version = "1.0.0"

[template.params.node_version]
type = "integer"
default = 20

[template.params.registry]
type = "string"

[template.workspace]
setup = ["setup-node {{ var.node_version }} {{ var.registry }}"]
"#,
    )
    .expect("template");
    assert_eq!(spec.params.len(), 2);
    assert_eq!(
        spec.params["node_version"].param_type,
        crate::workspace::template::params::ParamType::Integer
    );
}

#[test]
fn placeholders_without_declarations_are_rejected() {
    let error = TemplateSpec::parse(
        "[template]\nname = \"node\"\nversion = \"1.0.0\"\n[template.workspace]\nsetup = [\"x {{ var.missing }}\"]\n",
    )
    .expect_err("undeclared variable");
    assert!(format!("{error:#}").contains("undeclared"), "{error:#}");
}

#[test]
fn merge_combines_param_declarations() {
    let base = TemplateSpec::parse(
        "[template]\nname = \"b\"\nversion = \"1.0.0\"\n[template.params.shared]\ntype = \"string\"\ndefault = \"base\"\n",
    )
    .expect("base");
    let child = TemplateSpec::parse(
        "[template]\nname = \"c\"\nversion = \"1.0.0\"\n[template.params.shared]\ntype = \"string\"\ndefault = \"child\"\n[template.params.extra]\ntype = \"boolean\"\n",
    )
    .expect("child");
    let merged = TemplateSpec::merge(&base, &child).expect("merge");
    assert_eq!(merged.params.len(), 2);
    assert!(merged.params.contains_key("extra"));
}
