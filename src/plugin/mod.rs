use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub plugin: PluginInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginPermissions {
    #[serde(default)]
    pub network: bool,
    #[serde(default = "default_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default = "default_cpu_seconds")]
    pub max_cpu_seconds: u64,
    #[serde(default = "default_processes")]
    pub max_processes: u64,
    #[serde(default = "default_open_files")]
    pub max_open_files: u64,
}

impl Default for PluginPermissions {
    fn default() -> Self {
        Self {
            network: false,
            max_memory_mb: default_memory_mb(),
            max_cpu_seconds: default_cpu_seconds(),
            max_processes: default_processes(),
            max_open_files: default_open_files(),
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
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub permissions: PluginPermissions,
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
    pub timeout_secs: Option<u64>,
    pub permissions: PluginPermissions,
    pub path: String,
}

fn default_version() -> String {
    "0.0.0".to_string()
}

fn default_enabled() -> bool {
    true
}

pub fn plugins_root(state_dir: &Path) -> PathBuf {
    state_dir.join("plugins")
}

pub fn list(state_dir: &Path) -> Result<Vec<PluginView>> {
    let mut plugins = BTreeMap::new();
    for root in roots(state_dir) {
        for plugin in load_root(&root)? {
            plugins.insert(plugin.name.clone(), plugin);
        }
    }
    Ok(plugins.into_values().collect())
}

pub fn validate_path(path: &Path) -> Result<PluginView> {
    let manifest_path = if path.is_dir() {
        path.join("plugin.toml")
    } else {
        path.to_path_buf()
    };
    load_manifest(&manifest_path)
}

pub fn authorize_workspace_start(
    state_dir: &Path,
    operation_id: Option<&str>,
    sandbox: &crate::sandbox::SandboxMetadata,
    workspace: &crate::workspace::WorkspaceMetadata,
) -> Result<()> {
    let plugins = list(state_dir)?;
    for plugin in plugins.into_iter().filter(|plugin| {
        plugin.enabled && (plugin.kind == "policy" || plugin.kind == "policy-hook")
    }) {
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hook.pre_workspace_start",
            "params": {
                "operation_id": operation_id,
                "project": "default",
                "sandbox": { "id": sandbox.id, "name": sandbox.name },
                "workspace": {
                    "id": workspace.id,
                    "name": workspace.name,
                    "limits": workspace.limits,
                },
            }
        });
        let started = Instant::now();
        let decision = match run_plugin(&plugin, &request) {
            Ok(decision) => decision,
            Err(error) => {
                let outcome = if crate::error::code_of(&error) == crate::error::ErrorCode::Cancelled
                {
                    "cancelled"
                } else {
                    "error"
                };
                crate::metrics::plugin_finished(&plugin.name, outcome, started.elapsed());
                return Err(error);
            }
        };
        let allowed = decision
            .pointer("/result/decision")
            .or_else(|| decision.get("decision"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("allow");
        let outcome = match allowed {
            "allow" => "allow",
            "deny" => "deny",
            _ => "error",
        };
        crate::metrics::plugin_finished(&plugin.name, outcome, started.elapsed());
        if allowed == "deny" {
            let message = decision
                .pointer("/result/message")
                .or_else(|| decision.get("message"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("workspace start denied by policy plugin");
            return Err(crate::error::coded(
                crate::error::ErrorCode::PolicyDenied,
                format!("plugin {} denied workspace start: {message}", plugin.name),
            ));
        }
        if allowed != "allow" {
            bail!(
                "plugin {} returned an unknown decision '{allowed}'",
                plugin.name
            );
        }
    }
    Ok(())
}

fn roots(state_dir: &Path) -> Vec<PathBuf> {
    let mut roots = vec![plugins_root(state_dir)];
    roots.push(PathBuf::from("/etc/enclave/plugins.d"));
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(Path::new(&home).join(".config/enclave/plugins.d"));
    }
    roots
}

fn load_root(root: &Path) -> Result<Vec<PluginView>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", root.display()))
        }
    };
    let mut plugins = Vec::new();
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let manifest = entry.path().join("plugin.toml");
        if manifest.is_file() {
            plugins.push(load_manifest(&manifest)?);
        }
    }
    Ok(plugins)
}

fn load_manifest(path: &Path) -> Result<PluginView> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let manifest: PluginManifest =
        toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
    validate(&manifest.plugin)?;
    Ok(PluginView {
        name: manifest.plugin.name,
        version: manifest.plugin.version,
        kind: manifest.plugin.kind,
        command: manifest.plugin.command,
        args: manifest.plugin.args,
        enabled: manifest.plugin.enabled,
        timeout_secs: manifest.plugin.timeout_secs,
        permissions: manifest.plugin.permissions,
        path: path.to_string_lossy().to_string(),
    })
}

fn validate(info: &PluginInfo) -> Result<()> {
    if info.name.is_empty()
        || info.name.len() > 64
        || !info
            .name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("plugin name must be 1-64 safe characters");
    }
    if info.kind.is_empty() {
        bail!("plugin kind must not be empty");
    }
    let command = Path::new(&info.command);
    if !command.is_absolute() {
        bail!("plugin command must be an absolute path");
    }
    if !command.is_file() {
        bail!("plugin command {} is not a file", command.display());
    }
    if info.timeout_secs == Some(0) {
        bail!("plugin timeout_secs must be greater than 0");
    }
    validate_permissions(&info.permissions)?;
    Ok(())
}

fn validate_permissions(permissions: &PluginPermissions) -> Result<()> {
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
    Ok(())
}

fn run_plugin(plugin: &PluginView, request: &serde_json::Value) -> Result<serde_json::Value> {
    let timeout = plugin.timeout_secs.unwrap_or(10);
    let permissions = plugin.permissions.clone();
    let mut command = Command::new("timeout");
    command
        .arg(format!("{timeout}s"))
        .arg(&plugin.command)
        .args(&plugin.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    unsafe {
        command.pre_exec(move || apply_permissions(&permissions));
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("failed to start plugin {}", plugin.name))?;
    if let Some(mut stdin) = child.stdin.take() {
        serde_json::to_writer(&mut stdin, request)?;
        stdin.write_all(b"\n")?;
    }
    loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("failed to wait for plugin {}", plugin.name))?
        {
            let mut stdout = Vec::new();
            if let Some(mut pipe) = child.stdout.take() {
                pipe.read_to_end(&mut stdout)?;
            }
            let mut stderr = Vec::new();
            if let Some(mut pipe) = child.stderr.take() {
                pipe.read_to_end(&mut stderr)?;
            }
            if !status.success() {
                bail!(
                    "plugin {} failed ({}): {}",
                    plugin.name,
                    status,
                    String::from_utf8_lossy(&stderr).trim()
                );
            }
            let line = stdout
                .split(|byte| *byte == b'\n')
                .find(|line| !line.is_empty())
                .ok_or_else(|| anyhow::anyhow!("plugin {} returned no response", plugin.name))?;
            return serde_json::from_slice(line)
                .with_context(|| format!("plugin {} returned invalid JSON", plugin.name));
        }
        if crate::operation::cancellation_detected() || crate::operation::check_cancelled().is_err()
        {
            crate::workspace::cancel_group(child.id() as i32);
            let _ = child.wait();
            return Err(crate::operation::cancelled_error());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn apply_permissions(permissions: &PluginPermissions) -> std::io::Result<()> {
    if !permissions.network && unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    set_limit(libc::RLIMIT_AS, permissions.max_memory_mb * 1024 * 1024)?;
    set_limit(libc::RLIMIT_CPU, permissions.max_cpu_seconds)?;
    set_limit(libc::RLIMIT_NPROC, permissions.max_processes)?;
    set_limit(libc::RLIMIT_NOFILE, permissions.max_open_files)?;
    Ok(())
}

fn set_limit(resource: libc::__rlimit_resource_t, value: u64) -> std::io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
