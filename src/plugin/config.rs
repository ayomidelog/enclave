//! Plugin configuration validated against a declared JSON Schema.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use jsonschema::Validator;
use serde_json::Value;

use super::manifest::PluginView;

pub(crate) fn config_path(state_dir: &Path, name: &str) -> Result<PathBuf> {
    // Same name validation as state.rs/logs.rs: an unsanitized name here
    // traversed out of plugin-config to any JSON-parseable .json file.
    super::manifest::validate_name(name)?;
    Ok(state_dir.join("plugin-config").join(format!("{name}.json")))
}

pub(crate) fn load(state_dir: &Path, name: &str) -> Result<Option<Value>> {
    let path = config_path(state_dir, name)?;
    match fs::read(&path) {
        Ok(raw) => {
            let value: Value = serde_json::from_slice(&raw)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            Ok(Some(value))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

pub(crate) fn save(state_dir: &Path, name: &str, value: &Value) -> Result<()> {
    let path = config_path(state_dir, name)?;
    let parent = path.parent().expect("config path has a parent");
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let encoded = serde_json::to_vec_pretty(value).context("failed to encode plugin config")?;
    crate::fsutil::write_file_atomic(&path, &encoded, 0o600)
        .with_context(|| format!("failed to write {}", path.display()))
}

pub(crate) fn validate(plugin: &PluginView, _state_dir: &Path, value: &Value) -> Result<()> {
    let Some(schema_path) = plugin.config_schema.as_deref() else {
        return Ok(());
    };
    let root = super::process::plugin_root(plugin);
    let path = root.join(schema_path);
    let raw = fs::read(&path)
        .with_context(|| format!("failed to read config schema {}", path.display()))?;
    let schema: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse config schema {}", path.display()))?;
    let validator = Validator::new(&schema)
        .map_err(|error| anyhow::anyhow!("invalid config schema: {error}"))?;
    if let Err(error) = validator.validate(value) {
        bail!("plugin config does not match schema: {error}");
    }
    Ok(())
}

pub(crate) fn config_for(state_dir: &Path, plugin: &PluginView) -> Value {
    match load(state_dir, &plugin.name) {
        Ok(Some(value)) => value,
        Ok(None) => Value::Null,
        Err(error) => {
            // A corrupt config must not silently become a null config the
            // plugin then trusts: warn loudly with the plugin name.
            tracing::warn!(
                "plugin {} config unreadable, handing it null config: {error:#}",
                plugin.name
            );
            Value::Null
        }
    }
}
