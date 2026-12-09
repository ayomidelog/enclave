use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::signature::{self, TrustStore};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub plugin: PluginInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginPermissions {
    #[serde(default)]
    pub network: bool,
    #[serde(default)]
    pub filesystem_read: Vec<PathBuf>,
    #[serde(default)]
    pub filesystem_write: Vec<PathBuf>,
    #[serde(default)]
    pub secrets_read: Vec<String>,
    #[serde(default = "default_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default = "default_cpu_seconds")]
    pub max_cpu_seconds: u64,
    #[serde(default = "default_processes")]
    pub max_processes: u64,
    #[serde(default = "default_open_files")]
    pub max_open_files: u64,
    /// Run the plugin as this UID/GID instead of the daemon's. The data
    /// directory is chowned to it and the artifact tree is made readable.
    #[serde(default)]
    pub run_as_uid: Option<u32>,
    #[serde(default)]
    pub run_as_gid: Option<u32>,
    /// Install the host-escape seccomp deny filter. On unless disabled.
    #[serde(default = "default_seccomp")]
    pub seccomp: bool,
    /// CPU weight of the plugin's cgroup: a plugin's share of contended
    /// cores relative to its siblings.
    #[serde(default = "default_cpu_shares")]
    pub cpu_shares: u64,
}

impl Default for PluginPermissions {
    fn default() -> Self {
        Self {
            network: false,
            filesystem_read: Vec::new(),
            filesystem_write: Vec::new(),
            secrets_read: Vec::new(),
            max_memory_mb: default_memory_mb(),
            max_cpu_seconds: default_cpu_seconds(),
            max_processes: default_processes(),
            max_open_files: default_open_files(),
            run_as_uid: None,
            run_as_gid: None,
            seccomp: default_seccomp(),
            cpu_shares: default_cpu_shares(),
        }
    }
}

fn default_memory_mb() -> u64 {
    128
}
fn default_cpu_seconds() -> u64 {
    30
}
fn default_processes() -> u64 {
    32
}
fn default_open_files() -> u64 {
    64
}
fn default_seccomp() -> bool {
    true
}
fn default_cpu_shares() -> u64 {
    100
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginMode {
    #[default]
    Oneshot,
    LongLived,
}

impl PluginMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oneshot => "oneshot",
            Self::LongLived => "long_lived",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginFailurePolicy {
    #[default]
    FailClosed,
    FailOpen,
}

impl PluginFailurePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed => "fail_closed",
            Self::FailOpen => "fail_open",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginCommandDef {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub run: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginCommandView {
    pub name: String,
    pub description: String,
    pub run: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInfo {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    pub kind: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub providers: Vec<String>,
    /// Environment variable for each custom (non-built-in) provider.
    #[serde(default)]
    pub provider_env: BTreeMap<String, String>,
    #[serde(default)]
    pub stores: Vec<String>,
    #[serde(default)]
    pub sinks: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<String>,
    #[serde(default)]
    pub config_schema: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub mode: PluginMode,
    #[serde(default)]
    pub on_failure: PluginFailurePolicy,
    #[serde(default)]
    pub permissions: PluginPermissions,
    #[serde(default)]
    pub commands: Vec<PluginCommandDef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginView {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub enabled: bool,
    pub providers: Vec<String>,
    #[serde(default)]
    pub provider_env: BTreeMap<String, String>,
    pub stores: Vec<String>,
    pub sinks: Vec<String>,
    pub hooks: Vec<String>,
    pub config_schema: Option<String>,
    pub timeout_secs: Option<u64>,
    pub mode: PluginMode,
    pub on_failure: PluginFailurePolicy,
    pub signed: bool,
    pub permissions: PluginPermissions,
    pub path: String,
    #[serde(default)]
    pub commands: Vec<PluginCommandView>,
}

fn default_version() -> String {
    "0.0.0".to_string()
}

fn default_enabled() -> bool {
    true
}

pub(super) fn load_manifest(path: &Path, trust: Option<&TrustStore>) -> Result<PluginView> {
    let raw = std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    let manifest: PluginManifest =
        toml::from_str(text).with_context(|| format!("failed to parse {}", path.display()))?;
    validate(&manifest.plugin)?;
    let command = validate_command_location(&manifest.plugin.command, path)?;
    let commands = resolve_command_paths(&manifest.plugin, path)?;
    let signed = match trust {
        Some(trust) => {
            signature::verify(path, trust, &raw)?;
            true
        }
        None => false,
    };
    Ok(PluginView {
        name: manifest.plugin.name,
        version: manifest.plugin.version,
        kind: manifest.plugin.kind,
        command,
        args: manifest.plugin.args,
        enabled: manifest.plugin.enabled,
        providers: manifest.plugin.providers,
        provider_env: manifest.plugin.provider_env,
        stores: manifest.plugin.stores,
        sinks: manifest.plugin.sinks,
        hooks: manifest.plugin.hooks,
        config_schema: manifest.plugin.config_schema,
        timeout_secs: manifest.plugin.timeout_secs,
        mode: manifest.plugin.mode,
        on_failure: manifest.plugin.on_failure,
        signed,
        permissions: manifest.plugin.permissions,
        path: path.to_string_lossy().to_string(),
        commands,
    })
}

pub(super) fn validate(info: &PluginInfo) -> Result<()> {
    validate_name(&info.name)?;
    if info.kind.is_empty() {
        bail!("plugin kind must not be empty");
    }
    let command = Path::new(&info.command);
    if command.as_os_str().is_empty() {
        bail!("plugin command must not be empty");
    }
    if command
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        bail!("plugin command must be normalized");
    }
    if info
        .timeout_secs
        .is_some_and(|seconds| !(1..=300).contains(&seconds))
    {
        bail!("plugin timeout_secs must be between 1 and 300");
    }
    validate_providers(info)?;
    validate_commands(info)?;
    validate_storage(info)?;
    validate_sinks(info)?;
    validate_hooks(info)?;
    validate_config_schema(info)?;
    validate_permissions(info)?;
    Ok(())
}

pub(super) fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("plugin name must be 1-64 safe characters, start with a non-dot character, and not '.' or '..'");
    }
    Ok(())
}

fn validate_commands(info: &PluginInfo) -> Result<()> {
    let mut seen = BTreeSet::new();
    for command in &info.commands {
        validate_name(&command.name)
            .with_context(|| format!("plugin '{}' declares an invalid command name", info.name))?;
        if !seen.insert(command.name.clone()) {
            bail!(
                "plugin '{}' declares command '{}' more than once",
                info.name,
                command.name
            );
        }
        if command.description.len() > 256 {
            bail!(
                "plugin '{}' command '{}' description exceeds 256 characters",
                info.name,
                command.name
            );
        }
        let default_run = format!("commands/{}", command.name);
        let run = command.run.as_deref().unwrap_or(&default_run);
        let path = Path::new(run);
        if path.as_os_str().is_empty() {
            bail!(
                "plugin '{}' command '{}' run path must not be empty",
                info.name,
                command.name
            );
        }
        if path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            bail!(
                "plugin '{}' command '{}' run path must be relative to the artifact",
                info.name,
                command.name
            );
        }
    }
    Ok(())
}

fn validate_storage(info: &PluginInfo) -> Result<()> {
    let mut seen = BTreeSet::new();
    for store in &info.stores {
        if !matches!(store.as_str(), "snapshots" | "templates") {
            bail!("plugin stores contains unsupported store '{store}'");
        }
        if !seen.insert(store.clone()) {
            bail!("plugin stores lists '{store}' more than once");
        }
    }
    if info.kind == "storage" {
        if info.mode != PluginMode::LongLived {
            bail!("storage plugins require mode = \"long_lived\"");
        }
        if info.stores.is_empty() {
            bail!("storage plugins must declare at least one store");
        }
    }
    Ok(())
}

fn validate_sinks(info: &PluginInfo) -> Result<()> {
    let mut seen = BTreeSet::new();
    for sink in &info.sinks {
        if !matches!(sink.as_str(), "audit" | "events") {
            bail!("plugin sinks contains unsupported sink '{sink}'");
        }
        if !seen.insert(sink.clone()) {
            bail!("plugin sinks lists '{sink}' more than once");
        }
    }
    if info.kind == "sink" {
        if info.mode != PluginMode::LongLived {
            bail!("sink plugins require mode = \"long_lived\"");
        }
        if info.sinks.is_empty() {
            bail!("sink plugins must declare at least one sink");
        }
    }
    Ok(())
}

fn validate_hooks(info: &PluginInfo) -> Result<()> {
    let mut seen = BTreeSet::new();
    for hook in &info.hooks {
        if !matches!(
            hook.as_str(),
            "pre_start"
                | "post_start"
                | "pre_stop"
                | "post_stop"
                | "pre_snapshot"
                | "post_snapshot"
                | "pre_restore"
                | "post_restore"
                | "pre_clone"
                | "post_clone"
                | "pre_destroy"
                | "post_destroy"
        ) {
            bail!("plugin hooks contains unsupported hook '{hook}'");
        }
        if !seen.insert(hook.clone()) {
            bail!("plugin hooks lists '{hook}' more than once");
        }
    }
    if info.kind == "lifecycle" {
        if info.hooks.is_empty() {
            bail!("lifecycle plugins must declare at least one hook");
        }
    } else if !info.hooks.is_empty() {
        bail!("only lifecycle plugins may declare hooks");
    }
    Ok(())
}

fn validate_config_schema(info: &PluginInfo) -> Result<()> {
    if let Some(schema) = info.config_schema.as_deref() {
        let path = Path::new(schema);
        if path.as_os_str().is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            bail!("plugin config_schema must be a relative path inside the artifact");
        }
    }
    Ok(())
}

fn validate_provider_env(info: &PluginInfo) -> Result<()> {
    for (provider, env_var) in &info.provider_env {
        if provider.is_empty()
            || provider.len() > 64
            || !provider.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
            })
        {
            bail!("plugin provider_env has an invalid provider name '{provider}'");
        }
        if crate::auth::provider_env_var(provider).is_some() {
            bail!("plugin provider_env must not shadow built-in provider '{provider}'");
        }
        if !is_env_var(env_var) {
            bail!("plugin provider_env maps '{provider}' to an invalid variable '{env_var}'");
        }
        if !info.providers.contains(provider) {
            bail!("plugin provider_env maps '{provider}' which is not a declared provider");
        }
    }
    Ok(())
}

fn is_env_var(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_uppercase() => {}
        _ => return false,
    }
    value.len() <= 64
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn validate_permissions(info: &PluginInfo) -> Result<()> {
    let permissions = &info.permissions;
    if !(16..=1024).contains(&permissions.max_memory_mb) {
        bail!("plugin permissions.max_memory_mb must be between 16 and 1024");
    }
    if !(1..=300).contains(&permissions.max_cpu_seconds) {
        bail!("plugin permissions.max_cpu_seconds must be between 1 and 300");
    }
    if !(1..=256).contains(&permissions.max_processes) {
        bail!("plugin permissions.max_processes must be between 1 and 256");
    }
    if !(16..=4096).contains(&permissions.max_open_files) {
        bail!("plugin permissions.max_open_files must be between 16 and 4096");
    }
    if !(1..=10000).contains(&permissions.cpu_shares) {
        bail!("plugin permissions.cpu_shares must be between 1 and 10000");
    }
    if permissions.run_as_uid == Some(0) || permissions.run_as_gid == Some(0) {
        bail!("plugin permissions.run_as_uid/run_as_gid must not be 0; omit them to run as the daemon");
    }
    if permissions.run_as_uid.is_none() && permissions.run_as_gid.is_some() {
        bail!("plugin permissions.run_as_gid needs run_as_uid");
    }
    // The manifest must name real accounts: an arbitrary numeric uid the
    // host does not know (setup mistake or another user's uid number)
    // would otherwise run the plugin under that identity unchecked.
    if let Some(uid) = permissions.run_as_uid {
        let gid = permissions.run_as_gid.unwrap_or(uid);
        if !account_exists("/etc/passwd", uid) {
            bail!("plugin permissions.run_as_uid {uid} does not exist in /etc/passwd");
        }
        if !account_exists("/etc/group", gid) {
            bail!("plugin permissions.run_as_gid {gid} does not exist in /etc/group");
        }
    }
    validate_filesystem_paths("filesystem_read", &permissions.filesystem_read)?;
    validate_filesystem_paths("filesystem_write", &permissions.filesystem_write)?;
    let mut seen = BTreeSet::new();
    for provider in &permissions.secrets_read {
        let known = crate::auth::provider_env_var(provider).is_some()
            || info.provider_env.contains_key(provider);
        if !known {
            bail!("plugin permissions.secrets_read contains unsupported provider '{provider}'");
        }
        if !seen.insert(provider.clone()) {
            bail!("plugin permissions.secrets_read lists '{provider}' more than once");
        }
    }
    Ok(())
}

fn validate_providers(info: &PluginInfo) -> Result<()> {
    validate_provider_env(info)?;
    let mut seen = BTreeSet::new();
    for provider in &info.providers {
        let known = crate::auth::provider_env_var(provider).is_some()
            || info.provider_env.contains_key(provider);
        if !known {
            bail!(
                "plugin providers contains unsupported provider '{provider}'; declare its variable in provider_env"
            );
        }
        if !seen.insert(provider.clone()) {
            bail!("plugin providers lists '{provider}' more than once");
        }
    }
    if info.kind == "auth" {
        if info.mode != PluginMode::LongLived {
            bail!("auth plugins require mode = \"long_lived\"");
        }
        if info.providers.is_empty() {
            bail!("auth plugins must declare at least one provider");
        }
        for provider in &info.providers {
            if !info.permissions.secrets_read.contains(provider) {
                bail!(
                    "auth plugin provider '{provider}' requires permissions.secrets_read to include it"
                );
            }
        }
    }
    Ok(())
}

fn validate_filesystem_paths(label: &str, paths: &[PathBuf]) -> Result<()> {
    if paths.len() > 32 {
        bail!("plugin permissions.{label} accepts at most 32 paths");
    }
    let mut seen = BTreeSet::new();
    for path in paths {
        if !path.is_absolute() || path == Path::new("/") {
            bail!("plugin permissions.{label} paths must be absolute and not '/'");
        }
        if path.to_str().is_none()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            bail!(
                "plugin permissions.{label} path {} must be normalized and UTF-8",
                path.display()
            );
        }
        if !seen.insert(path.clone()) {
            bail!(
                "plugin permissions.{label} lists {} more than once",
                path.display()
            );
        }
    }
    Ok(())
}

pub(super) fn artifact_root(manifest_path: &Path) -> &Path {
    manifest_path.parent().unwrap_or_else(|| Path::new("/"))
}

fn validate_command_location(command: &str, manifest_path: &Path) -> Result<String> {
    let command = Path::new(command);
    let root = std::fs::canonicalize(artifact_root(manifest_path)).with_context(|| {
        format!(
            "failed to resolve plugin directory {}",
            artifact_root(manifest_path).display()
        )
    })?;
    let candidate = if command.is_absolute() {
        command.to_path_buf()
    } else {
        root.join(command)
    };
    let command = std::fs::canonicalize(&candidate)
        .with_context(|| format!("failed to resolve plugin command {}", candidate.display()))?;
    if !command.is_file() {
        bail!("plugin command {} is not a file", command.display());
    }
    if command.starts_with(&root) {
        return Ok(command.to_string_lossy().to_string());
    }
    if ["/usr", "/bin", "/sbin", "/lib", "/lib64"]
        .iter()
        .any(|system| command.starts_with(system))
    {
        return Ok(command.to_string_lossy().to_string());
    }
    bail!(
        "plugin command {} must be inside the plugin artifact or a system runtime path",
        command.display()
    )
}

/// Resolve each declared CLI command to the executable inside the artifact.
///
/// Unlike the hook command, a CLI command must be plugin-supplied: system
/// runtime paths would let a manifest re-export an arbitrary host binary as
/// an `enclave` subcommand.
fn resolve_command_paths(
    info: &PluginInfo,
    manifest_path: &Path,
) -> Result<Vec<PluginCommandView>> {
    let root = std::fs::canonicalize(artifact_root(manifest_path)).with_context(|| {
        format!(
            "failed to resolve plugin directory {}",
            artifact_root(manifest_path).display()
        )
    })?;
    let mut views = Vec::with_capacity(info.commands.len());
    for command in &info.commands {
        let default_run = format!("commands/{}", command.name);
        let run = command.run.as_deref().unwrap_or(&default_run);
        let candidate = root.join(run);
        let resolved = std::fs::canonicalize(&candidate).with_context(|| {
            format!(
                "plugin '{}' command '{}' has no executable at {}",
                info.name,
                command.name,
                candidate.display()
            )
        })?;
        if !resolved.is_file() {
            bail!(
                "plugin '{}' command '{}' at {} is not a file",
                info.name,
                command.name,
                resolved.display()
            );
        }
        if !resolved.starts_with(&root) {
            bail!(
                "plugin '{}' command '{}' escapes the plugin artifact",
                info.name,
                command.name
            );
        }
        views.push(PluginCommandView {
            name: command.name.clone(),
            description: command.description.clone(),
            run: resolved.to_string_lossy().to_string(),
        });
    }
    Ok(views)
}

/// Whether `id` appears as the uid/gid field of a line in a passwd/group
/// file (`name:x:id:...`).
fn account_exists(path: &str, id: u32) -> bool {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return false;
    };
    contents.lines().any(|line| {
        let mut fields = line.split(':');
        let _name = fields.next();
        let _x = fields.next();
        fields
            .next()
            .is_some_and(|field| field.parse::<u32>() == Ok(id))
    })
}
