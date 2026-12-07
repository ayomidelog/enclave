//! Typed template variables and their `{{ var.name }}` placeholders.
//!
//! A template declares its variables with a type and an optional default.
//! Placeholders in string fields render from caller-supplied values: fields
//! that affect the build (setup commands, the seed reference, the extends
//! reference) render when the template is built, while workspace fields
//! (environment, network names) render again when it is instantiated, so one
//! template can seed workspaces that differ. Numeric fields take literals
//! only; a variable renders textually wherever a string is accepted.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ParamType {
    String,
    Integer,
    Boolean,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParamSpec {
    #[serde(rename = "type")]
    pub param_type: ParamType,
    #[serde(default)]
    #[schemars(with = "Option<serde_json::Value>")]
    pub default: Option<toml::Value>,
    #[serde(default)]
    pub description: Option<String>,
}

impl ParamSpec {
    pub fn validate(&self, name: &str) -> Result<()> {
        if !valid_param_name(name) {
            bail!("template param '{name}' must match [A-Za-z_][A-Za-z0-9_]*");
        }
        if let Some(default) = &self.default {
            coerce(&default_value_json(default), self.param_type).with_context(|| {
                format!("template param '{name}' has a default of the wrong type")
            })?;
        }
        Ok(())
    }
}

/// Every placeholder name in `{{ var.name }}` order of appearance.
pub fn placeholders(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let inner = after[..end].trim();
        if let Some(name) = inner
            .strip_prefix("var.")
            .map(str::trim)
            .filter(|name| valid_param_name(name))
        {
            names.push(name.to_string());
        }
        rest = &after[end + 2..];
    }
    names
}

pub fn valid_param_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Validate caller values against the declarations and render each to the
/// text its placeholders receive. Unknown names, missing values without a
/// default, and mistyped values are all errors.
pub fn resolve_values(
    declarations: &BTreeMap<String, ParamSpec>,
    provided: &BTreeMap<String, serde_json::Value>,
) -> Result<BTreeMap<String, String>> {
    for name in provided.keys() {
        if !declarations.contains_key(name) {
            bail!("template has no param '{name}'");
        }
    }
    let mut resolved = BTreeMap::new();
    for (name, spec) in declarations {
        let value = match provided.get(name) {
            Some(value) => value.clone(),
            None => match &spec.default {
                Some(default) => default_value_json(default),
                None => bail!("template param '{name}' has no value and no default"),
            },
        };
        resolved.insert(
            name.clone(),
            coerce(&value, spec.param_type)
                .with_context(|| format!("template param '{name}' has the wrong type"))?,
        );
    }
    Ok(resolved)
}

/// Replace every placeholder with its resolved value. Unknown names are an
/// error even when a value exists, so a typo fails rather than rendering.
pub fn render_text(text: &str, resolved: &BTreeMap<String, String>) -> Result<String> {
    let mut rendered = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let inner = after[..end].trim();
        let Some(name) = inner.strip_prefix("var.").map(str::trim) else {
            rendered.push_str(&rest[..start + 2]);
            rest = after;
            continue;
        };
        let Some(value) = resolved.get(name) else {
            bail!("template variable '{name}' has no value");
        };
        rendered.push_str(&rest[..start]);
        rendered.push_str(value);
        rest = &after[end + 2..];
    }
    rendered.push_str(rest);
    Ok(rendered)
}

fn coerce(value: &serde_json::Value, param_type: ParamType) -> Result<String> {
    match param_type {
        ParamType::String => match value {
            serde_json::Value::String(text) => Ok(text.clone()),
            serde_json::Value::Number(number) => Ok(number.to_string()),
            serde_json::Value::Bool(boolean) => Ok(boolean.to_string()),
            _ => bail!("expected a string-compatible value"),
        },
        ParamType::Integer => match value {
            serde_json::Value::Number(number) => number
                .as_i64()
                .map(|value| value.to_string())
                .ok_or_else(|| anyhow::anyhow!("expected an integer")),
            serde_json::Value::String(text) => text
                .trim()
                .parse::<i64>()
                .map(|value| value.to_string())
                .map_err(|_| anyhow::anyhow!("expected an integer")),
            _ => bail!("expected an integer"),
        },
        ParamType::Boolean => match value {
            serde_json::Value::Bool(boolean) => Ok(boolean.to_string()),
            serde_json::Value::String(text) => match text.trim() {
                "true" => Ok("true".to_string()),
                "false" => Ok("false".to_string()),
                _ => bail!("expected a boolean"),
            },
            _ => bail!("expected a boolean"),
        },
    }
}

#[cfg(test)]
#[path = "../../../tests/src/workspace/template_params.rs"]
mod tests;

fn default_value_json(value: &toml::Value) -> serde_json::Value {
    match value {
        toml::Value::String(text) => serde_json::Value::String(text.clone()),
        toml::Value::Integer(number) => serde_json::json!(*number),
        toml::Value::Boolean(boolean) => serde_json::Value::Bool(*boolean),
        other => serde_json::Value::String(other.to_string()),
    }
}
