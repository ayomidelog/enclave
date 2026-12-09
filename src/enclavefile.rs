use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::resource_limits::validate_cpu_percent;
use crate::sandbox::BootstrapMethod;

mod diagnostic;

pub use diagnostic::EnclavefileDiagnostic;

pub const ENCLAVEFILE_NAME: &str = "Enclavefile";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct Enclavefile {
    pub sandbox: SandboxSection,
    #[serde(default)]
    pub workspace: BTreeMap<String, WorkspaceSection>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SandboxSection {
    pub name: String,
    #[serde(default = "default_suite")]
    pub suite: String,
    /// The Debian mirror the sandbox is bootstrapped from.
    ///
    /// Omitted means the built-in default, which is what every Enclavefile did
    /// before the field existed. The config file has a `mirror` too, but that one is
    /// a default for `enclave create`'s flag and has no way to reach `enclave up`;
    /// this one travels with the project, the same as `suite` does.
    pub mirror: Option<String>,
    #[serde(default)]
    pub bootstrap_method: BootstrapMethod,
    pub memory_mb: Option<u64>,
    pub cpu_percent: Option<f64>,
    pub max_procs: Option<u64>,
    /// Total disk budget for the sandbox's workspaces, in MiB.
    pub disk_mb: Option<u64>,
    /// Maximum number of workspace runtimes this sandbox may run at once.
    pub max_running_workspaces: Option<usize>,
    #[serde(default)]
    pub setup: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WorkspaceSection {
    pub name: String,
    pub run: Option<String>,
    pub path: Option<String>,
    pub workspace_dir: Option<String>,
    pub cpu_seconds: Option<u64>,
    pub cpu_percent: Option<f64>,
    pub memory_mb: Option<u64>,
    pub max_procs: Option<u64>,
    pub max_open_files: Option<u64>,
    pub disk_mb: Option<u64>,
    #[serde(default)]
    pub clear_tmp_on_restart: bool,
    /// Create a snapshot before destroying the workspace.
    #[serde(default)]
    pub snapshot_before_destroy: bool,
    /// Create a snapshot before an idle runtime is stopped.
    #[serde(default)]
    pub snapshot_before_idle_stop: bool,
    /// Create a snapshot before a disk resize shrinks the managed image.
    #[serde(default)]
    pub snapshot_before_resize_shrink: bool,
    /// Take a scheduled snapshot this often, in seconds.
    pub snapshot_auto_interval_secs: Option<u64>,
    /// Snapshots the sweeper retains; older unpinned ones are collected.
    pub snapshot_retain_latest: Option<usize>,
    /// Keep this workspace through idle sweeps and destroy-after retention.
    #[serde(default)]
    pub keep_running: bool,
    /// Override the daemon's idle-stop window for this workspace.
    pub idle_stop_after_secs: Option<u64>,
    /// Override the daemon's destroy-after window for this workspace.
    pub destroy_after_secs: Option<u64>,
    /// Lifetime of the Enclavefile `run` command, when it is a background job.
    pub run_ttl_secs: Option<u64>,
    /// Keep the workspace alive while its `run` command is alive.
    #[serde(default)]
    pub run_keep_running: bool,
    #[serde(default)]
    pub auth: Vec<String>,
    /// The auth namespace this workspace's tokens are read from.
    ///
    /// Omitted means the state directory's shared namespace.
    pub owner: Option<String>,
    #[serde(default)]
    pub env_tokens: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    pub network: Option<NetworkSection>,
}

/// Either-model network section: the legacy policy or a new-model policy
/// file in place. The `mode` key discriminates — only the new model has
/// it — so sections without it parse exactly as before.
#[derive(Debug, Clone)]
pub enum NetworkSection {
    Legacy(crate::network::policy::WorkspaceNetworkPolicy),
    New(enclave_netpolicy::policy_file::RawPolicyFile),
}

impl<'de> serde::Deserialize<'de> for NetworkSection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = toml::Value::deserialize(deserializer)?;
        if value.get("mode").is_some() {
            value
                .try_into()
                .map(NetworkSection::New)
                .map_err(serde::de::Error::custom)
        } else {
            value
                .try_into()
                .map(NetworkSection::Legacy)
                .map_err(serde::de::Error::custom)
        }
    }
}

impl schemars::JsonSchema for NetworkSection {
    fn schema_name() -> String {
        "NetworkSection".to_string()
    }

    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        use schemars::schema::{Schema, SchemaObject, SubschemaValidation};
        Schema::Object(SchemaObject {
            subschemas: Some(Box::new(SubschemaValidation {
                any_of: Some(vec![
                    crate::network::policy::WorkspaceNetworkPolicy::json_schema(gen),
                    enclave_netpolicy::policy_file::RawPolicyFile::json_schema(gen),
                ]),
                ..Default::default()
            })),
            ..Default::default()
        })
    }
}

/// A validated section split for the wire: the `network` param (legacy
/// policy or bundle JSON), preset provenance when the file named one, and
/// published ports from the ingress section to merge with `ports`.
pub struct NetworkWire {
    pub network: serde_json::Value,
    pub preset: Option<serde_json::Value>,
    pub publish: Vec<String>,
}

impl NetworkSection {
    /// Validate the section the way creation will consume it.
    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            NetworkSection::Legacy(policy) => policy.validate(),
            NetworkSection::New(file) => {
                let mut file = file.clone();
                let publish = file.take_publish();
                for spec in &publish {
                    crate::workspace::PublishedPortSpec::parse(spec)?;
                }
                let (bundle, _) = file
                    .into_bundle()
                    .map_err(|error| anyhow::anyhow!("{error}"))?;
                crate::network::policy_doc::validate_for_apply(
                    &bundle,
                    enclave_netpolicy::policy::AdminFlags::default(),
                    None,
                )?;
                Ok(())
            }
        }
    }

    /// Split the section for workspace creation params.
    pub fn wire(&self) -> anyhow::Result<NetworkWire> {
        match self {
            NetworkSection::Legacy(policy) => Ok(NetworkWire {
                network: serde_json::to_value(policy)?,
                preset: None,
                publish: Vec::new(),
            }),
            NetworkSection::New(file) => {
                let mut file = file.clone();
                let publish = file.take_publish();
                let (bundle, provenance) = file
                    .into_bundle()
                    .map_err(|error| anyhow::anyhow!("{error}"))?;
                Ok(NetworkWire {
                    network: serde_json::to_value(bundle)?,
                    preset: provenance.map(|provenance| {
                        serde_json::json!({
                            "name": provenance.name,
                            "version": provenance.version,
                        })
                    }),
                    publish,
                })
            }
        }
    }
}

fn default_suite() -> String {
    "bookworm".to_string()
}

pub fn find_enclavefile(start_dir: &Path) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(directory) = current {
        let candidate = directory.join(ENCLAVEFILE_NAME);
        if candidate.is_file() {
            return Some(candidate);
        }
        current = directory.parent();
    }
    None
}

pub fn load_enclavefile(path: &Path) -> Result<Enclavefile> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    parse_enclavefile(&content)
}

pub fn parse_enclavefile(content: &str) -> Result<Enclavefile> {
    let enclavefile: Enclavefile =
        toml::from_str(content).context("failed to parse Enclavefile")?;
    validate_enclavefile(&enclavefile).map_err(|diagnostic| anyhow::anyhow!(diagnostic.message))?;
    Ok(enclavefile)
}

/// Validate an Enclavefile and return structured diagnostics.
///
/// A valid document yields an empty vector. The first parse or semantic error is
/// reported with a stable code, a field path when known, and a best-effort line.
pub fn diagnostics(content: &str) -> Vec<EnclavefileDiagnostic> {
    match toml::from_str::<Enclavefile>(content) {
        Err(error) => vec![diagnostic::toml_diagnostic(content, &error)],
        Ok(enclavefile) => match validate_enclavefile(&enclavefile) {
            Ok(()) => Vec::new(),
            Err(mut diagnostic) => {
                if diagnostic.line.is_none() {
                    if let Some(field) = diagnostic.field.as_deref() {
                        diagnostic.line = diagnostic::field_line(content, field);
                    }
                }
                vec![diagnostic]
            }
        },
    }
}

fn validate_enclavefile(enclavefile: &Enclavefile) -> Result<(), EnclavefileDiagnostic> {
    if enclavefile.sandbox.name.is_empty() {
        return Err(EnclavefileDiagnostic::new(
            "ENCLAVEFILE_SANDBOX_NAME",
            "sandbox.name",
            "Enclavefile: sandbox.name must not be empty",
        ));
    }
    if enclavefile.sandbox.suite.is_empty() {
        return Err(EnclavefileDiagnostic::new(
            "ENCLAVEFILE_SANDBOX_SUITE",
            "sandbox.suite",
            "Enclavefile: sandbox.suite must not be empty",
        ));
    }
    crate::sandbox::validate_debootstrap_inputs(
        &enclavefile.sandbox.suite,
        enclavefile
            .sandbox
            .mirror
            .as_deref()
            .unwrap_or(crate::sandbox::DEFAULT_DEBIAN_MIRROR),
    )
    .map_err(|err| {
        EnclavefileDiagnostic::new(
            "ENCLAVEFILE_SANDBOX_INVALID",
            "sandbox",
            format!("Enclavefile: sandbox is invalid: {err}"),
        )
    })?;
    if let Some(cpu_percent) = enclavefile.sandbox.cpu_percent {
        validate_cpu_percent(cpu_percent).map_err(|err| {
            EnclavefileDiagnostic::new(
                "ENCLAVEFILE_SANDBOX_CPU",
                "sandbox.cpu_percent",
                format!("Enclavefile: sandbox.cpu_percent is invalid: {err}"),
            )
        })?;
    }
    if enclavefile.sandbox.max_running_workspaces == Some(0) {
        return Err(EnclavefileDiagnostic::new(
            "ENCLAVEFILE_SANDBOX_MAX_RUNNING",
            "sandbox.max_running_workspaces",
            "Enclavefile: sandbox.max_running_workspaces must be greater than 0",
        ));
    }
    for (key, ws) in &enclavefile.workspace {
        if ws.name.is_empty() {
            return Err(EnclavefileDiagnostic::new(
                "ENCLAVEFILE_WORKSPACE_NAME",
                &format!("workspace.{key}.name"),
                format!("Enclavefile: workspace.{key}.name must not be empty"),
            ));
        }
        if let Some(network) = &ws.network {
            network.validate().map_err(|error| {
                EnclavefileDiagnostic::new(
                    "ENCLAVEFILE_WORKSPACE_NETWORK",
                    &format!("workspace.{key}.network"),
                    format!("Enclavefile: workspace.{key}.network is invalid: {error:#}"),
                )
            })?;
        }
        if let Some(cpu_percent) = ws.cpu_percent {
            validate_cpu_percent(cpu_percent).map_err(|err| {
                EnclavefileDiagnostic::new(
                    "ENCLAVEFILE_WORKSPACE_CPU",
                    &format!("workspace.{key}.cpu_percent"),
                    format!("Enclavefile: workspace.{key}.cpu_percent is invalid: {err}"),
                )
            })?;
        }
        if let Some(path) = &ws.path {
            if path.trim().is_empty() {
                return Err(EnclavefileDiagnostic::new(
                    "ENCLAVEFILE_WORKSPACE_PATH",
                    &format!("workspace.{key}.path"),
                    format!("Enclavefile: workspace.{key}.path must not be empty"),
                ));
            }
        }
        if let Some(path) = &ws.workspace_dir {
            if path.trim().is_empty() {
                return Err(EnclavefileDiagnostic::new(
                    "ENCLAVEFILE_WORKSPACE_PATH",
                    &format!("workspace.{key}.workspace_dir"),
                    format!("Enclavefile: workspace.{key}.workspace_dir must not be empty"),
                ));
            }
        }
        if ws.path.is_some() && ws.workspace_dir.is_some() {
            return Err(EnclavefileDiagnostic::new(
                "ENCLAVEFILE_WORKSPACE_PATH_CONFLICT",
                &format!("workspace.{key}"),
                format!("Enclavefile: workspace.{key} cannot define both path and workspace_dir"),
            ));
        }
        if let Some(owner) = &ws.owner {
            crate::auth::validate_user_id(owner).map_err(|err| {
                EnclavefileDiagnostic::new(
                    "ENCLAVEFILE_WORKSPACE_OWNER",
                    &format!("workspace.{key}.owner"),
                    format!("Enclavefile: workspace.{key}.owner is invalid: {err}"),
                )
            })?;
        }
        for provider in &ws.auth {
            let normalized = provider.trim().to_ascii_lowercase();
            if crate::auth::provider_env_var(&normalized).is_none() {
                return Err(EnclavefileDiagnostic::new(
                    "ENCLAVEFILE_WORKSPACE_AUTH",
                    &format!("workspace.{key}.auth"),
                    format!(
                        "Enclavefile: workspace.{key}.auth contains unsupported provider '{}'; supported providers: {}",
                        provider,
                        crate::auth::supported_providers().join(", ")
                    ),
                ));
            }
        }
        for env_token in &ws.env_tokens {
            let normalized = env_token.trim().to_ascii_uppercase();
            crate::auth::validate_env_token_name(&normalized).map_err(|err| {
                EnclavefileDiagnostic::new(
                    "ENCLAVEFILE_WORKSPACE_ENV_TOKEN",
                    &format!("workspace.{key}.env_tokens"),
                    format!(
                        "Enclavefile: workspace.{key}.env_tokens contains invalid token '{}': {err}",
                        env_token
                    ),
                )
            })?;
        }
        let mut parsed_ports = Vec::with_capacity(ws.ports.len());
        for port in &ws.ports {
            parsed_ports.push(
                crate::workspace::PublishedPortSpec::parse(port).map_err(|err| {
                    EnclavefileDiagnostic::new(
                        "ENCLAVEFILE_WORKSPACE_PORT",
                        &format!("workspace.{key}.ports"),
                        format!(
                            "Enclavefile: workspace.{key}.ports contains invalid port '{}': {}",
                            port, err
                        ),
                    )
                })?,
            );
        }
        crate::workspace::validate_published_ports(&parsed_ports).map_err(|err| {
            EnclavefileDiagnostic::new(
                "ENCLAVEFILE_WORKSPACE_PORTS",
                &format!("workspace.{key}.ports"),
                format!("Enclavefile: workspace.{key}.ports is invalid: {err}"),
            )
        })?;
    }
    Ok(())
}

pub fn scaffold_enclavefile() -> String {
    r#"[sandbox]
name = "devbox"
suite = "bookworm"
# memory_mb = 4096
# cpu_percent = 50
# max_procs = 512

setup = [
  # Commands run inside the sandbox on creation and are re-run by `enclave up`
  # and `enclave restart` so Enclavefile changes can be applied safely.
  # Use idempotent commands (e.g. "apt install -y …") so they are safe to
  # re-run when the Enclavefile changes.
  # Example:
  # "apt install -y nodejs python3",
]

# Define workspaces below. Each [workspace.<id>] block creates a workspace.
#
# [workspace.shell]
# name = "shell"
#
# [workspace.api]
# name = "api"
# run = "node server.js"
# cpu_percent = 25
# memory_mb = 2048
# max_procs = 256
# max_open_files = 65535
# workspace_dir = "./project"
# auth = ["github", "npm"]
# owner = "alice"
# env_tokens takes any variable name. A provider's variable reads that provider's
# token; any other name reads the store slot it derives, so NETFLIX_PASSWORD is
# stored with `enclave auth store --user alice --provider netflix-password`.
# env_tokens = ["ENCLAVE_TOKEN"]
# ports = ["127.0.0.1:3001:3000/tcp"]
"#
    .to_string()
}

pub fn resolve_workspace_host_dir(
    enclavefile_path: &Path,
    raw: &str,
    field_name: &str,
) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{field_name} must not be empty");
    }
    let base_dir = enclavefile_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("failed to determine Enclavefile parent directory"))?;
    let candidate = if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        base_dir.join(trimmed)
    };
    let canonical = candidate.canonicalize().with_context(|| {
        format!(
            "failed to resolve {field_name} '{}' (ensure the directory exists and is readable)",
            trimmed
        )
    })?;
    if !canonical.is_dir() {
        bail!(
            "{field_name} '{}' must resolve to an existing directory",
            trimmed
        );
    }
    Ok(canonical.to_string_lossy().to_string())
}
