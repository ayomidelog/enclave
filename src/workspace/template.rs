use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::Digest;

use super::template_spec::TemplateSpec;
use super::{
    create_workspace_with_options, restore_workspace_snapshot, workspace_metadata,
    WorkspaceCreateOptions, WorkspaceLimits, WorkspaceMetadata,
};

mod build;
pub use build::build_from_spec;
mod lockfile;
pub use lockfile::{read_lockfile, LockedBase, TemplateLockfile};
pub(crate) mod params;
mod registry;
pub use registry::{export_template, fetch_template, import_template, FetchSource};
pub(crate) mod setup_cache;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TemplateManifest {
    pub name: String,
    pub version: String,
    #[serde(default = "default_project")]
    pub project: String,
    pub created_at: String,
    pub source_sandbox: String,
    pub source_workspace: String,
    pub workspace: TemplateWorkspace,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<TemplateSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<TemplateProvenance>,
    #[serde(default)]
    pub snapshot_digest: String,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub scope: String,
}

/// The content digest of a template version: its definition, workspace
/// settings, and the digest of the stored snapshot tree. Manifests written
/// before digests existed load with empty strings and hash to the digest
/// they would have carried.
pub fn manifest_digest(manifest: &TemplateManifest) -> String {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        name: &'a str,
        version: &'a str,
        definition: Option<&'a TemplateSpec>,
        workspace: &'a TemplateWorkspace,
        snapshot_digest: &'a str,
    }
    let input = DigestInput {
        name: &manifest.name,
        version: &manifest.version,
        definition: manifest.definition.as_ref(),
        workspace: &manifest.workspace,
        snapshot_digest: &manifest.snapshot_digest,
    };
    let encoded = serde_json::to_vec(&input).unwrap_or_default();
    format!("{:x}", sha2::Sha256::digest(&encoded))
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TemplateProvenance {
    pub created_at: String,
    pub daemon_version: String,
    pub kernel: String,
    #[serde(default)]
    pub bases: Vec<String>,
    #[serde(default)]
    pub setup: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TemplateWorkspace {
    pub limits: WorkspaceLimits,
    pub auth_providers: Vec<String>,
    pub owner: Option<String>,
    pub env_tokens: Vec<String>,
    pub clear_tmp_on_restart: bool,
    pub keep_running: bool,
    pub idle_stop_after_secs: Option<u64>,
    pub destroy_after_secs: Option<u64>,
    #[serde(default)]
    pub network_policy: crate::network::policy::WorkspaceNetworkPolicy,
    /// New-model template network layer, merged under the workspace
    /// document at apply (pinned template version only; moves in the
    /// template report as drift, never silently).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netpolicy_layer: Option<enclave_netpolicy::policy::RawLayerDocument>,
}

pub fn template_root(state_dir: &Path) -> PathBuf {
    state_dir.join("templates")
}

pub fn project_root(state_dir: &Path, project: &str) -> PathBuf {
    if project == crate::project::DEFAULT_PROJECT {
        template_root(state_dir)
    } else {
        crate::project::templates_dir(state_dir, project)
    }
}

fn current_root(state_dir: &Path) -> PathBuf {
    project_root(state_dir, &crate::project::current())
}

/// Where a template lives. Reads search project, then user, then system, and
/// the first scope holding a match wins; writes target one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateScope {
    Project,
    User,
    System,
}

impl TemplateScope {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "project" => Ok(Self::Project),
            "user" => Ok(Self::User),
            "system" => Ok(Self::System),
            _ => bail!("template scope must be project, user, or system"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::User => "user",
            Self::System => "system",
        }
    }
}

fn user_root(state_dir: &Path) -> PathBuf {
    let uid = crate::operation::actor().unwrap_or_else(|| unsafe { libc::geteuid() as u32 });
    state_dir
        .join("users")
        .join(uid.to_string())
        .join("templates")
}

fn system_root() -> PathBuf {
    if let Ok(dir) = std::env::var("ENCLAVE_SYSTEM_TEMPLATES") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    PathBuf::from("/etc/enclave/templates.d")
}

fn scope_root(state_dir: &Path, scope: TemplateScope) -> PathBuf {
    match scope {
        TemplateScope::Project => current_root(state_dir),
        TemplateScope::User => user_root(state_dir),
        TemplateScope::System => system_root(),
    }
}

fn search_roots(state_dir: &Path) -> [(TemplateScope, PathBuf); 3] {
    [
        (TemplateScope::Project, current_root(state_dir)),
        (TemplateScope::User, user_root(state_dir)),
        (TemplateScope::System, system_root()),
    ]
}

pub fn build(
    state_dir: &Path,
    sandbox_selector: &str,
    workspace_selector: &str,
    name: &str,
    version: &str,
    scope: TemplateScope,
) -> Result<TemplateManifest> {
    crate::operation::check_cancelled()?;
    validate_component(name, "template name")?;
    validate_component(version, "template version")?;
    let workspace = workspace_metadata(state_dir, sandbox_selector, workspace_selector)?;
    let network_policy =
        crate::network::policy::WorkspaceNetworkPolicy::read(Path::new(&workspace.workspace_path))?;
    let netpolicy_layer = captured_netpolicy_layer(Path::new(&workspace.workspace_path))?;
    let project = crate::project::current();
    let destination = scope_root(state_dir, scope).join(name).join(version);
    if destination.exists() {
        bail!("template {name}@{version} already exists");
    }
    let snapshot_name = format!(
        "template-{}-{}",
        name,
        &uuid::Uuid::new_v4().to_string()[..8]
    );
    let snapshot = super::create_workspace_snapshot_unmirrored(
        state_dir,
        &workspace.sandbox_id,
        &workspace.id,
        Some(&snapshot_name),
        super::SnapshotOptions::default(),
    )?;
    let staging = destination.with_file_name(format!(
        ".{name}-{version}-{}.staging",
        &uuid::Uuid::new_v4().to_string()[..8]
    ));
    let mut installed_by_me = false;
    let result = (|| {
        std::fs::create_dir_all(destination.parent().expect("template parent"))
            .with_context(|| format!("failed to create {}", destination.display()))?;
        let _ = std::fs::remove_dir_all(&staging);
        super::snapshot::copy_dir_recursive(Path::new(&snapshot.path), &staging, None)?;
        super::snapshot::seal_snapshot_payloads(&staging)?;
        crate::operation::check_cancelled()?;
        std::fs::rename(&staging, &destination)
            .with_context(|| format!("failed to install {}", destination.display()))?;
        installed_by_me = true;
        let mut manifest = TemplateManifest {
            name: name.to_string(),
            version: version.to_string(),
            project: project.clone(),
            created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            source_sandbox: workspace.sandbox_id.clone(),
            source_workspace: workspace.id.clone(),
            definition: None,
            provenance: None,
            snapshot_digest: String::new(),
            digest: String::new(),
            scope: String::new(),
            workspace: TemplateWorkspace {
                limits: workspace.limits.clone(),
                auth_providers: workspace.auth_providers.clone(),
                owner: workspace.owner.clone(),
                env_tokens: workspace.env_tokens.clone(),
                clear_tmp_on_restart: workspace.clear_tmp_on_restart,
                keep_running: workspace.keep_running,
                idle_stop_after_secs: workspace.idle_stop_after_secs,
                destroy_after_secs: workspace.destroy_after_secs,
                network_policy,
                netpolicy_layer,
            },
        };
        manifest.scope = scope.as_str().to_string();
        install_manifest(&destination, &mut manifest, &[])?;
        crate::plugin::storage::put_template(state_dir, &project, name, version, &destination)?;
        Ok(manifest)
    })();
    let _ = std::fs::remove_dir_all(&snapshot.path);
    if result.is_err() {
        let _ = crate::plugin::storage::delete_template(state_dir, &project, name, version);
        let _ = std::fs::remove_dir_all(&staging);
        // Only remove the destination when this call installed it: a
        // rename failure here can mean a concurrent build of the same
        // name@version won, and deleting it would destroy the winner.
        if installed_by_me {
            let _ = std::fs::remove_dir_all(&destination);
        }
    }
    result
}

pub fn list(state_dir: &Path, scope: Option<TemplateScope>) -> Result<Vec<TemplateManifest>> {
    let mut manifests = Vec::new();
    for (candidate, root) in search_roots(state_dir) {
        if scope.is_some_and(|scope| scope != candidate) {
            continue;
        }
        for mut manifest in list_in(&root)? {
            manifest.scope = candidate.as_str().to_string();
            manifests.push(manifest);
        }
    }
    manifests.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.version.cmp(&right.version))
    });
    Ok(manifests)
}

pub fn count(state_dir: &Path, project: &str) -> Result<usize> {
    Ok(list_in(&project_root(state_dir, project))?.len())
}

fn list_in(root: &Path) -> Result<Vec<TemplateManifest>> {
    let mut manifests = Vec::new();
    let Ok(names) = std::fs::read_dir(root) else {
        return Ok(manifests);
    };
    for name in names.flatten() {
        if !name.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let Ok(versions) = std::fs::read_dir(name.path()) else {
            continue;
        };
        for version in versions.flatten() {
            let manifest = version.path().join("manifest.json");
            if let Ok(raw) = std::fs::read(&manifest) {
                if let Ok(manifest) = serde_json::from_slice::<TemplateManifest>(&raw) {
                    manifests.push(manifest);
                }
            }
        }
    }
    Ok(manifests)
}

/// Resolve an exact version or the highest stored semver version matching a
/// range. Without a pinned scope the first scope holding a match wins.
pub fn resolve_template_version(
    state_dir: &Path,
    name: &str,
    selector: &str,
    scope: Option<TemplateScope>,
) -> Result<(TemplateScope, String)> {
    validate_component(name, "template name")?;
    if selector.is_empty() {
        bail!("template version selector must not be empty");
    }
    let requirement = semver::VersionReq::parse(selector).ok();
    let mut missing = true;
    for (candidate, root) in search_roots(state_dir) {
        if scope.is_some_and(|scope| scope != candidate) {
            continue;
        }
        let root = root.join(name);
        if root.join(selector).is_dir() {
            return Ok((candidate, selector.to_string()));
        }
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        missing = false;
        let Some(requirement) = &requirement else {
            continue;
        };
        let mut matched = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let Some(version) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if let Ok(parsed) = semver::Version::parse(&version) {
                if requirement.matches(&parsed) {
                    matched.push((parsed, version));
                }
            }
        }
        matched.sort_by(|left, right| left.0.cmp(&right.0));
        if let Some((_, version)) = matched.pop() {
            return Ok((candidate, version));
        }
    }
    if missing {
        bail!("template {name} was not found");
    }
    Err(anyhow::anyhow!(
        "no template {name} matches version range '{selector}'"
    ))
}

pub fn get(
    state_dir: &Path,
    name: &str,
    version: &str,
    scope: Option<TemplateScope>,
) -> Result<TemplateManifest> {
    let fetch_error = ensure_exact_remote_version(state_dir, name, version);
    let (found, version) = resolve_template_version(state_dir, name, version, scope).map_err(
        |error| match fetch_error {
            Some(fetch) => error.context(format!(
                "template {name}@{version} not found locally and remote fetch failed: {fetch:#}"
            )),
            None => error,
        },
    )?;
    let path = scope_root(state_dir, found)
        .join(name)
        .join(&version)
        .join("manifest.json");
    let raw =
        std::fs::read(&path).with_context(|| format!("template {name}@{version} was not found"))?;
    let mut manifest: TemplateManifest = serde_json::from_slice(&raw)?;
    manifest.scope = found.as_str().to_string();
    Ok(manifest)
}

fn ensure_exact_remote_version(
    state_dir: &Path,
    name: &str,
    selector: &str,
) -> Option<anyhow::Error> {
    if selector.contains(['^', '~', '>', '<', '=', '*', ',']) {
        return None;
    }
    if current_root(state_dir).join(name).join(selector).is_dir() {
        return None;
    }
    // Returned so callers can distinguish "not found anywhere" from
    // "the remote fetch itself failed" (auth/network/404 in the store).
    crate::plugin::storage::ensure_template_local(
        state_dir,
        &crate::project::current(),
        name,
        selector,
    )
    .err()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstantiatedTemplate {
    pub workspace: WorkspaceMetadata,
    pub template: String,
    pub version: String,
    pub digest: String,
}

pub fn instantiate(
    state_dir: &Path,
    sandbox_selector: &str,
    template_name: &str,
    version: &str,
    new_name: &str,
    scope: Option<TemplateScope>,
) -> Result<InstantiatedTemplate> {
    crate::operation::check_cancelled()?;
    let (found, version) = match resolve_template_version(state_dir, template_name, version, scope)
    {
        Ok(resolved) => resolved,
        Err(error) => {
            let fetch_error = ensure_exact_remote_version(state_dir, template_name, version);
            resolve_template_version(state_dir, template_name, version, scope).map_err(|_| {
                match fetch_error {
                    Some(fetch) => error.context(format!(
                        "remote fetch for {template_name}@{version} also failed: {fetch:#}"
                    )),
                    None => error,
                }
            })?
        }
    };
    let manifest = get(state_dir, template_name, &version, scope)?;
    if let Some(definition) = &manifest.definition {
        let survivors = definition.unresolved_placeholders();
        if !survivors.is_empty() {
            bail!(
                "template {template_name}@{version} still references variables ({}); rebuild it with values",
                survivors.join(", ")
            );
        }
    }
    let digest = manifest_digest(&manifest);
    let template_dir = scope_root(state_dir, found)
        .join(template_name)
        .join(&version);
    let target = create_workspace_with_options(
        state_dir,
        sandbox_selector,
        new_name,
        WorkspaceCreateOptions {
            limits: manifest.workspace.limits,
            home_mount_source: None,
            auth_providers: manifest.workspace.auth_providers,
            owner: manifest.workspace.owner,
            env_tokens: manifest.workspace.env_tokens,
            published_ports: Vec::new(),
            clear_tmp_on_restart: manifest.workspace.clear_tmp_on_restart,
            keep_running: manifest.workspace.keep_running,
            snapshot_policy: Default::default(),
            idle_stop_after_secs: manifest.workspace.idle_stop_after_secs,
            destroy_after_secs: manifest.workspace.destroy_after_secs,
            network_policy: manifest.workspace.network_policy.clone(),
            netpolicy: None,
            cloned_from: None,
            template: Some(super::TemplateRef {
                name: template_name.to_string(),
                version: version.clone(),
                digest: digest.clone(),
            }),
        },
    )?;
    let seed_name = format!(
        "template-{}-{}",
        template_name,
        &uuid::Uuid::new_v4().to_string()[..8]
    );
    let target_snapshot = super::snapshot::snapshot_path(&target, &seed_name);
    let result = (|| {
        crate::operation::check_cancelled()?;
        super::snapshot::copy_dir_recursive(&template_dir, &target_snapshot, None)?;
        restore_workspace_snapshot(state_dir, &target.sandbox_id, &target.id, &seed_name)
    })();
    let _ = std::fs::remove_dir_all(&target_snapshot);
    if let Err(error) = result {
        let _ = super::destroy_workspace(state_dir, &target.sandbox_id, &target.id);
        return Err(error).context("failed to seed workspace from template");
    }
    Ok(InstantiatedTemplate {
        workspace: workspace_metadata(state_dir, &target.sandbox_id, &target.id)?,
        template: template_name.to_string(),
        version,
        digest,
    })
}

pub fn remove(state_dir: &Path, name: &str, version: &str, scope: TemplateScope) -> Result<()> {
    crate::operation::check_cancelled()?;
    validate_component(name, "template name")?;
    validate_component(version, "template version")?;
    let root = scope_root(state_dir, scope);
    let path = root.join(name).join(version);
    if !path.is_dir() {
        if crate::plugin::storage::has_store(state_dir, "templates")? {
            crate::plugin::storage::delete_template(
                state_dir,
                &crate::project::current(),
                name,
                version,
            )?;
            return Ok(());
        }
        bail!("template {name}@{version} was not found");
    }
    crate::plugin::storage::delete_template(state_dir, &crate::project::current(), name, version)?;
    std::fs::remove_dir_all(&path)
        .with_context(|| format!("failed to remove {}", path.display()))?;
    if root
        .join(name)
        .read_dir()
        .is_ok_and(|mut entries| entries.next().is_none())
    {
        let _ = std::fs::remove_dir(root.join(name));
    }
    if root != template_root(state_dir)
        && root
            .read_dir()
            .is_ok_and(|mut entries| entries.next().is_none())
    {
        let _ = std::fs::remove_dir(&root);
    }
    Ok(())
}

pub(crate) fn validate_component(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 63
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains("..")
        || value.chars().any(char::is_control)
    {
        bail!("{label} must be a plain name of 1-63 characters");
    }
    Ok(())
}

fn default_project() -> String {
    crate::project::DEFAULT_PROJECT.to_string()
}

/// Hash the stored snapshot tree, seal the manifest digest, and write the
/// manifest together with the lockfile recording the build's bases.
fn install_manifest(
    destination: &Path,
    manifest: &mut TemplateManifest,
    bases: &[LockedBase],
) -> Result<()> {
    manifest.snapshot_digest = super::snapshot::digest_tree(&[
        ("fs", &destination.join("fs")),
        ("home-upper", &destination.join("home-upper")),
    ])?;
    manifest.digest = manifest_digest(manifest);
    crate::fsutil::write_file_atomic(
        &destination.join("manifest.json"),
        &serde_json::to_vec_pretty(&manifest)?,
        0o600,
    )?;
    lockfile::write_lockfile(
        destination,
        &manifest.name,
        &manifest.version,
        &manifest.digest,
        bases,
    )
}

#[cfg(test)]
#[path = "../../tests/src/workspace/template.rs"]
mod tests;

/// The workspace layer of the source workspace's applied network document,
/// captured into the template so governance pinning sees the same layer the
/// workspace was built under. None when the workspace has no document.
pub(crate) fn captured_netpolicy_layer(
    workspace_path: &Path,
) -> Result<Option<enclave_netpolicy::policy::RawLayerDocument>> {
    let doc = crate::network::policy_doc::read_doc(workspace_path)?;
    Ok(doc.and_then(|doc| {
        doc.bundle
            .layers
            .get(&enclave_netpolicy::policy::Layer::Workspace)
            .cloned()
    }))
}
