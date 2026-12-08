//! Declarative template files and semver inheritance.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use schemars::JsonSchema;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::network::policy::WorkspaceNetworkPolicy;

use super::template::params::{placeholders, ParamSpec};
use super::template::validate_component;
use super::WorkspaceLimits;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateFile {
    pub template: TemplateSpec,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateSpec {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub extends: Option<String>,
    #[serde(default)]
    pub params: BTreeMap<String, ParamSpec>,
    #[serde(default)]
    pub workspace: WorkspaceSpec,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSpec {
    #[serde(default)]
    pub limits: LimitsSpec,
    #[serde(default)]
    pub lifecycle: LifecycleSpec,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub network: Option<WorkspaceNetworkPolicy>,
    #[serde(default)]
    pub setup: Vec<String>,
    #[serde(default)]
    pub seed: Option<SeedSpec>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LimitsSpec {
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub disk_mb: Option<u64>,
    #[serde(default)]
    pub cpu_percent: Option<f64>,
    #[serde(default)]
    pub max_procs: Option<u64>,
    #[serde(default)]
    pub max_open_files: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LifecycleSpec {
    #[serde(default)]
    pub idle_stop_after_secs: Option<u64>,
    #[serde(default)]
    pub destroy_after_secs: Option<u64>,
    #[serde(default)]
    pub keep_running: Option<bool>,
    #[serde(default)]
    pub clear_tmp_on_restart: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SeedSpec {
    pub from_snapshot: String,
}

impl TemplateSpec {
    pub fn parse(text: &str) -> Result<Self> {
        let file: TemplateFile = toml::from_str(text).context("invalid template TOML")?;
        file.template.validate()?;
        Ok(file.template)
    }

    pub fn validate(&self) -> Result<()> {
        validate_component(&self.name, "template name")?;
        Version::parse(&self.version)
            .with_context(|| format!("template version '{}' is not semver", self.version))?;
        for (name, spec) in &self.params {
            spec.validate(name)?;
        }
        for name in self.placeholder_names() {
            if !self.params.contains_key(&name) {
                bail!("template uses undeclared variable '{name}'");
            }
        }
        if let Some(extends) = &self.extends {
            if placeholders(extends).is_empty() {
                parse_template_ref(extends)?;
            }
        }
        self.workspace.validate()
    }

    /// Every variable name referenced anywhere in the spec.
    fn placeholder_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut texts = Vec::new();
        if let Some(description) = &self.description {
            texts.push(description.as_str());
        }
        if let Some(extends) = &self.extends {
            texts.push(extends.as_str());
        }
        texts.extend(self.workspace.setup.iter().map(String::as_str));
        texts.extend(self.workspace.env.keys().map(String::as_str));
        texts.extend(self.workspace.env.values().map(String::as_str));
        if let Some(seed) = &self.workspace.seed {
            texts.push(seed.from_snapshot.as_str());
        }
        if let Some(network) = &self.workspace.network {
            texts.extend(network_texts(network));
        }
        for text in texts {
            names.extend(placeholders(text));
        }
        names.sort();
        names.dedup();
        names
    }

    /// Placeholder names surviving in a stored definition. Builds render the
    /// text before parsing, so a stored definition is always concrete; a
    /// survivor means the record was hand-edited and instantiate refuses it.
    pub(crate) fn unresolved_placeholders(&self) -> Vec<String> {
        self.placeholder_names()
    }

    pub fn merge(base: &Self, child: &Self) -> Result<Self> {
        let mut merged = child.clone();
        merged.extends = None;
        merged.description = child
            .description
            .clone()
            .or_else(|| base.description.clone());
        let mut params = base.params.clone();
        params.extend(child.params.clone());
        merged.params = params;
        merged.workspace.limits = LimitsSpec {
            memory_mb: child
                .workspace
                .limits
                .memory_mb
                .or(base.workspace.limits.memory_mb),
            disk_mb: child
                .workspace
                .limits
                .disk_mb
                .or(base.workspace.limits.disk_mb),
            cpu_percent: child
                .workspace
                .limits
                .cpu_percent
                .or(base.workspace.limits.cpu_percent),
            max_procs: child
                .workspace
                .limits
                .max_procs
                .or(base.workspace.limits.max_procs),
            max_open_files: child
                .workspace
                .limits
                .max_open_files
                .or(base.workspace.limits.max_open_files),
        };
        merged.workspace.lifecycle = LifecycleSpec {
            idle_stop_after_secs: child
                .workspace
                .lifecycle
                .idle_stop_after_secs
                .or(base.workspace.lifecycle.idle_stop_after_secs),
            destroy_after_secs: child
                .workspace
                .lifecycle
                .destroy_after_secs
                .or(base.workspace.lifecycle.destroy_after_secs),
            keep_running: child
                .workspace
                .lifecycle
                .keep_running
                .or(base.workspace.lifecycle.keep_running),
            clear_tmp_on_restart: child
                .workspace
                .lifecycle
                .clear_tmp_on_restart
                .or(base.workspace.lifecycle.clear_tmp_on_restart),
        };
        let mut env = base.workspace.env.clone();
        env.extend(child.workspace.env.clone());
        merged.workspace.env = env;
        merged.workspace.network = child
            .workspace
            .network
            .clone()
            .or_else(|| base.workspace.network.clone());
        let mut setup = base.workspace.setup.clone();
        setup.extend(child.workspace.setup.clone());
        merged.workspace.setup = setup;
        merged.workspace.seed = child
            .workspace
            .seed
            .clone()
            .or_else(|| base.workspace.seed.clone());
        merged.validate()?;
        Ok(merged)
    }

    pub fn to_limits(&self) -> WorkspaceLimits {
        WorkspaceLimits {
            memory_bytes: self
                .workspace
                .limits
                .memory_mb
                .map(|mb| mb.checked_mul(1024 * 1024).unwrap_or(u64::MAX)),
            disk_bytes: self
                .workspace
                .limits
                .disk_mb
                .map(|mb| mb.checked_mul(1024 * 1024).unwrap_or(u64::MAX)),
            cpu_percent: self.workspace.limits.cpu_percent,
            max_processes: self.workspace.limits.max_procs,
            max_open_files: self.workspace.limits.max_open_files,
            cpu_seconds: None,
        }
    }
}

impl WorkspaceSpec {
    fn validate(&self) -> Result<()> {
        for (field, value) in [
            ("memory_mb", self.limits.memory_mb),
            ("disk_mb", self.limits.disk_mb),
            ("max_procs", self.limits.max_procs),
            ("max_open_files", self.limits.max_open_files),
        ] {
            if value.is_some_and(|value| value == 0) {
                bail!("template workspace limits.{field} must be greater than zero");
            }
        }
        // MiB-to-bytes conversion must not wrap: an overflowing value would
        // silently become a tiny limit in release builds.
        for (field, value) in [
            ("memory_mb", self.limits.memory_mb),
            ("disk_mb", self.limits.disk_mb),
        ] {
            if value.is_some_and(|mb| mb > u64::MAX / (1024 * 1024)) {
                bail!("template workspace limits.{field} exceeds the maximum representable size");
            }
        }
        if self
            .limits
            .cpu_percent
            .is_some_and(|value| !(value > 0.0 && value <= 100.0))
        {
            bail!("template workspace limits.cpu_percent must be between 0 and 100");
        }
        for (key, value) in &self.env {
            if !valid_env_name(key) {
                bail!("template workspace env key '{key}' is not a valid variable name");
            }
            if value.contains('\0') {
                bail!("template workspace env value for '{key}' contains a NUL byte");
            }
        }
        if let Some(network) = &self.network {
            if network_texts(network)
                .iter()
                .all(|text| placeholders(text).is_empty())
            {
                network.validate()?;
            }
        }
        if self.setup.len() > 64 {
            bail!("template workspace setup accepts at most 64 commands");
        }
        for command in &self.setup {
            if command.trim().is_empty() || command.len() > 4096 || command.contains('\0') {
                bail!("template workspace setup commands must be 1-4096 characters without NULs");
            }
        }
        if let Some(seed) = &self.seed {
            if placeholders(&seed.from_snapshot).is_empty() {
                crate::workspace::template_spec::parse_template_ref(&seed.from_snapshot)
                    .context("template seed must use NAME@VERSION_RANGE")?;
            }
        }
        Ok(())
    }
}

fn network_texts(network: &WorkspaceNetworkPolicy) -> Vec<&str> {
    let mut texts = Vec::new();
    texts.extend(network.preset.as_deref());
    for rule in &network.egress {
        texts.extend(rule.to.iter().map(String::as_str));
        texts.extend(rule.protocol.as_deref());
    }
    for rule in &network.ingress {
        texts.extend(rule.from.iter().map(String::as_str));
        texts.extend(rule.protocol.as_deref());
    }
    texts
}

fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub fn parse_template_ref(value: &str) -> Result<(String, VersionReq)> {
    let (name, requirement) = value
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("template reference must use NAME@VERSION_RANGE"))?;
    validate_component(name, "template name")?;
    let requirement = VersionReq::parse(requirement)
        .with_context(|| format!("invalid semver range '{requirement}'"))?;
    Ok((name.to_string(), requirement))
}

pub fn resolve_version(versions: &[String], requirement: &VersionReq) -> Option<String> {
    versions
        .iter()
        .filter_map(|version| {
            Version::parse(version)
                .ok()
                .map(|parsed| (parsed, version.clone()))
        })
        .filter(|(parsed, _)| requirement.matches(parsed))
        .max_by(|left, right| left.0.cmp(&right.0))
        .map(|(_, version)| version)
}

#[cfg(test)]
#[path = "../../tests/src/workspace/template_spec.rs"]
mod tests;
