//! Building a template from a declarative file.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};

use crate::workspace::template_spec::{
    parse_template_ref, LifecycleSpec, LimitsSpec, SeedSpec, TemplateSpec, WorkspaceSpec,
};
use crate::workspace::{
    copy_dir_recursive, create_workspace_snapshot_unmirrored, create_workspace_with_options,
    destroy_workspace, exec_workspace_command_with_options, restore_workspace_snapshot,
    start_workspace_with_security, stop_workspace, WorkspaceCreateOptions, WorkspaceExecOptions,
    WorkspaceMetadata,
};

use super::{
    get, resolve_template_version, validate_component, LockedBase, TemplateManifest,
    TemplateProvenance, TemplateWorkspace,
};

pub fn build_from_spec(
    state_dir: &Path,
    sandbox_selector: &str,
    text: &str,
    provided: &BTreeMap<String, serde_json::Value>,
    scope: super::TemplateScope,
) -> Result<TemplateManifest> {
    crate::operation::check_cancelled()?;
    let declared = TemplateSpec::parse(text)?;
    let resolved = super::params::resolve_values(&declared.params, provided)?;
    let spec = TemplateSpec::parse(&super::params::render_text(text, &resolved)?)?;
    let (spec, bases) = resolve_extends(state_dir, spec)?;
    validate_component(&spec.name, "template name")?;
    validate_component(&spec.version, "template version")?;
    let project = crate::project::current();
    let destination = super::scope_root(state_dir, scope)
        .join(&spec.name)
        .join(&spec.version);
    if destination.exists() {
        bail!("template {}@{} already exists", spec.name, spec.version);
    }
    let sandbox_meta = crate::registry::with_registry(state_dir, |registry| {
        let sandbox_id = crate::sandbox::resolve_sandbox_id(registry, sandbox_selector)?;
        registry
            .sandboxes
            .get(&sandbox_id)
            .map(|entry| entry.metadata.clone())
            .ok_or_else(|| anyhow::anyhow!("sandbox '{sandbox_selector}' not found"))
    })?;
    let base_digests: Vec<String> = bases.iter().map(|base| base.digest.clone()).collect();
    let env: Vec<(String, String)> = spec
        .workspace
        .env
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let resolved_seed = match &spec.workspace.seed {
        Some(seed) => Some(resolved_seed_identity(state_dir, &seed.from_snapshot)?),
        None => None,
    };
    let key = super::setup_cache::key_for(&super::setup_cache::SetupInputs {
        base_digests: &base_digests,
        setup: &spec.workspace.setup,
        env: &env,
        seed: resolved_seed.as_deref(),
        sandbox_name: &sandbox_meta.name,
        sandbox_suite: &sandbox_meta.suite,
        sandbox_mirror: &sandbox_meta.mirror,
    });
    let cache_stage = destination.with_file_name(format!(
        ".{}-{}-cache-{}.staging",
        spec.name,
        spec.version,
        short_id()
    ));
    if super::setup_cache::fetch(state_dir, &key, &cache_stage)? {
        let mut manifest = manifest_for(
            &spec,
            &sandbox_meta.name,
            &format!("setup-cache:{key}"),
            &bases,
            None,
        );
        manifest.scope = scope.as_str().to_string();
        let staging = destination.with_file_name(format!(
            ".{}-{}-{}.staging",
            spec.name,
            spec.version,
            short_id()
        ));
        let stored = store(
            state_dir,
            &project,
            &mut manifest,
            &bases,
            &cache_stage,
            &destination,
            &staging,
        );
        let _ = std::fs::remove_dir_all(&cache_stage);
        return stored;
    }

    let scratch_name = format!("template-build-{}", short_id());
    let scratch = create_workspace_with_options(
        state_dir,
        sandbox_selector,
        &scratch_name,
        workspace_options(&spec),
    )?;

    let result = (|| {
        if let Some(seed) = &spec.workspace.seed {
            restore_seed(state_dir, &scratch, seed)?;
        }
        let started =
            start_workspace_with_security(state_dir, &scratch.sandbox_id, &scratch.id, None, None)?;
        run_setup(state_dir, &started, &spec.workspace)?;
        crate::operation::check_cancelled()?;

        let snapshot = create_workspace_snapshot_unmirrored(
            state_dir,
            &started.sandbox_id,
            &started.id,
            Some(&format!("template-{}-{}", spec.name, short_id())),
            crate::workspace::SnapshotOptions::default(),
        )?;
        let netpolicy_layer = super::captured_netpolicy_layer(Path::new(&started.workspace_path))?;
        let mut manifest = manifest_for(
            &spec,
            &started.sandbox_id,
            &started.id,
            &bases,
            netpolicy_layer,
        );
        manifest.scope = scope.as_str().to_string();
        let staging = destination.with_file_name(format!(
            ".{}-{}-{}.staging",
            spec.name,
            spec.version,
            short_id()
        ));
        let stored = store(
            state_dir,
            &project,
            &mut manifest,
            &bases,
            Path::new(&snapshot.path),
            &destination,
            &staging,
        );
        if stored.is_ok() {
            super::setup_cache::store(state_dir, &key, Path::new(&snapshot.path));
        }
        let _ = std::fs::remove_dir_all(&snapshot.path);
        stored
    })();

    // A successful build must not silently leak its scratch workspace:
    // warn with the scratch id so the leak is operator-visible.
    if let Err(error) = stop_workspace(state_dir, &scratch.sandbox_id, &scratch.id) {
        tracing::warn!(
            "template build scratch workspace {} in sandbox {} was not stopped: {error:#}",
            scratch.id,
            scratch.sandbox_id
        );
    }
    if let Err(error) = destroy_workspace(state_dir, &scratch.sandbox_id, &scratch.id) {
        tracing::warn!(
            "template build scratch workspace {} in sandbox {} was not destroyed: {error:#}",
            scratch.id,
            scratch.sandbox_id
        );
    }
    result
}

pub(crate) fn resolve_extends(
    state_dir: &Path,
    spec: TemplateSpec,
) -> Result<(TemplateSpec, Vec<LockedBase>)> {
    let mut layers = vec![spec];
    let mut bases = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(layers[0].name.clone());
    loop {
        let Some(extends) = layers.last().and_then(|layer| layer.extends.clone()) else {
            break;
        };
        let (name, requirement) = parse_template_ref(&extends)?;
        if !seen.insert(name.clone()) {
            bail!("template extends cycle reaches '{name}' twice");
        }
        if layers.len() > 32 {
            bail!("template extends chain is deeper than 32 levels");
        }
        let (_, version) =
            resolve_template_version(state_dir, &name, &requirement.to_string(), None)?;
        let manifest = get(state_dir, &name, &version, None)?;
        bases.push(LockedBase {
            name: name.clone(),
            version: version.clone(),
            requirement: extends.clone(),
            digest: super::manifest_digest(&manifest),
        });
        layers.push(
            manifest
                .definition
                .clone()
                .unwrap_or_else(|| spec_from_manifest(&manifest)),
        );
    }
    let mut merged = layers.pop().expect("extends chain holds the top spec");
    while let Some(layer) = layers.pop() {
        merged = TemplateSpec::merge(&merged, &layer)?;
    }
    merged.extends = None;
    Ok((merged, bases))
}

fn spec_from_manifest(manifest: &TemplateManifest) -> TemplateSpec {
    let limits = &manifest.workspace.limits;
    TemplateSpec {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        description: None,
        extends: None,
        params: BTreeMap::new(),
        workspace: WorkspaceSpec {
            limits: LimitsSpec {
                memory_mb: limits.memory_bytes.map(|bytes| bytes.div_ceil(1024 * 1024)),
                disk_mb: limits.disk_bytes.map(|bytes| bytes.div_ceil(1024 * 1024)),
                cpu_percent: limits.cpu_percent,
                max_procs: limits.max_processes,
                max_open_files: limits.max_open_files,
            },
            lifecycle: LifecycleSpec {
                idle_stop_after_secs: manifest.workspace.idle_stop_after_secs,
                destroy_after_secs: manifest.workspace.destroy_after_secs,
                keep_running: Some(manifest.workspace.keep_running),
                clear_tmp_on_restart: Some(manifest.workspace.clear_tmp_on_restart),
            },
            env: Default::default(),
            network: Some(manifest.workspace.network_policy.clone()),
            setup: Vec::new(),
            seed: None,
        },
    }
}

fn workspace_options(spec: &TemplateSpec) -> WorkspaceCreateOptions {
    let lifecycle = &spec.workspace.lifecycle;
    WorkspaceCreateOptions {
        limits: spec.to_limits(),
        home_mount_source: None,
        auth_providers: Vec::new(),
        owner: None,
        env_tokens: Vec::new(),
        published_ports: Vec::new(),
        clear_tmp_on_restart: lifecycle.clear_tmp_on_restart.unwrap_or(false),
        keep_running: lifecycle.keep_running.unwrap_or(false),
        snapshot_policy: Default::default(),
        idle_stop_after_secs: lifecycle.idle_stop_after_secs,
        destroy_after_secs: lifecycle.destroy_after_secs,
        network_policy: spec.workspace.network.clone().unwrap_or_default(),
        netpolicy: None,
        cloned_from: None,
        template: None,
    }
}

fn restore_seed(state_dir: &Path, workspace: &WorkspaceMetadata, seed: &SeedSpec) -> Result<()> {
    let (name, requirement) = parse_template_ref(&seed.from_snapshot)?;
    let requirement = requirement.to_string();
    let (found, version) = match resolve_template_version(state_dir, &name, &requirement, None) {
        Ok(resolved) => resolved,
        Err(error) => {
            super::ensure_exact_remote_version(state_dir, &name, &requirement);
            resolve_template_version(state_dir, &name, &requirement, None).map_err(|_| error)?
        }
    };
    let template_dir = super::scope_root(state_dir, found)
        .join(&name)
        .join(&version);
    let seed_name = format!("template-seed-{}", short_id());
    let target = crate::workspace::snapshot::snapshot_path(workspace, &seed_name);
    let result = (|| {
        copy_dir_recursive(&template_dir, &target, None)?;
        restore_workspace_snapshot(state_dir, &workspace.sandbox_id, &workspace.id, &seed_name)?;
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&target);
    result
}

fn run_setup(state_dir: &Path, workspace: &WorkspaceMetadata, spec: &WorkspaceSpec) -> Result<()> {
    if spec.setup.is_empty() {
        return Ok(());
    }
    let env: Vec<(String, String)> = spec
        .env
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    for command in &spec.setup {
        crate::operation::check_cancelled()?;
        let result = exec_workspace_command_with_options(
            state_dir,
            &workspace.sandbox_id,
            &workspace.id,
            "/home",
            &["/bin/sh".to_string(), "-c".to_string(), command.clone()],
            WorkspaceExecOptions {
                env: env.clone(),
                ..Default::default()
            },
        )?;
        if result.exit_code != 0 {
            bail!(
                "template setup command `{command}` exited with {}: {}",
                result.exit_code,
                result.stderr.trim()
            );
        }
    }
    Ok(())
}

fn manifest_for(
    spec: &TemplateSpec,
    source_sandbox: &str,
    source_workspace: &str,
    bases: &[LockedBase],
    netpolicy_layer: Option<enclave_netpolicy::policy::RawLayerDocument>,
) -> TemplateManifest {
    let now = timestamp();
    TemplateManifest {
        name: spec.name.clone(),
        version: spec.version.clone(),
        project: crate::project::current(),
        created_at: now.clone(),
        source_sandbox: source_sandbox.to_string(),
        source_workspace: source_workspace.to_string(),
        definition: Some(spec.clone()),
        provenance: Some(TemplateProvenance {
            created_at: now,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            kernel: kernel_release(),
            bases: bases
                .iter()
                .map(|base| format!("{}@{}", base.name, base.version))
                .collect(),
            setup: spec.workspace.setup.clone(),
        }),
        snapshot_digest: String::new(),
        digest: String::new(),
        scope: String::new(),
        workspace: TemplateWorkspace {
            limits: spec.to_limits(),
            auth_providers: Vec::new(),
            owner: None,
            env_tokens: Vec::new(),
            clear_tmp_on_restart: spec
                .workspace
                .lifecycle
                .clear_tmp_on_restart
                .unwrap_or(false),
            keep_running: spec.workspace.lifecycle.keep_running.unwrap_or(false),
            idle_stop_after_secs: spec.workspace.lifecycle.idle_stop_after_secs,
            destroy_after_secs: spec.workspace.lifecycle.destroy_after_secs,
            network_policy: spec.workspace.network.clone().unwrap_or_default(),
            netpolicy_layer,
        },
    }
}

fn store(
    state_dir: &Path,
    project: &str,
    manifest: &mut TemplateManifest,
    bases: &[LockedBase],
    snapshot_path: &Path,
    destination: &Path,
    staging: &Path,
) -> Result<TemplateManifest> {
    std::fs::create_dir_all(destination.parent().expect("template parent"))
        .with_context(|| format!("failed to create {}", destination.display()))?;
    let _ = std::fs::remove_dir_all(staging);
    copy_dir_recursive(snapshot_path, staging, None)?;
    crate::workspace::snapshot::seal_snapshot_payloads(staging)?;
    crate::operation::check_cancelled()?;
    if let Err(error) = std::fs::rename(staging, destination) {
        // Rename failed (possibly a concurrent build won the name): clean
        // our staging, but never touch destination here.
        let _ = std::fs::remove_dir_all(staging);
        return Err(error).with_context(|| format!("failed to install {}", destination.display()));
    }
    let result = (|| {
        super::install_manifest(destination, manifest, bases)?;
        crate::plugin::storage::put_template(
            state_dir,
            project,
            &manifest.name,
            &manifest.version,
            destination,
        )?;
        Ok(manifest.clone())
    })();
    if result.is_err() {
        // The rename above succeeded, so destination is ours to remove.
        // (A rename failure returns earlier via `?` and must NOT delete
        // the destination: a concurrent build may have won it.)
        let _ = crate::plugin::storage::delete_template(
            state_dir,
            project,
            &manifest.name,
            &manifest.version,
        );
        let _ = std::fs::remove_dir_all(destination);
        let _ = std::fs::remove_dir_all(staging);
    }
    result
}

fn timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn short_id() -> String {
    uuid::Uuid::new_v4().to_string()[..8].to_string()
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

/// Resolve a seed reference to `name@version:digest` for cache keying,
/// mirroring restore_seed's resolution (including the remote exact-version
/// fetch fallback).
fn resolved_seed_identity(state_dir: &Path, reference: &str) -> Result<String> {
    let (name, requirement) = parse_template_ref(reference)?;
    let requirement = requirement.to_string();
    let (found, version) = match resolve_template_version(state_dir, &name, &requirement, None) {
        Ok(resolved) => resolved,
        Err(error) => {
            super::ensure_exact_remote_version(state_dir, &name, &requirement);
            resolve_template_version(state_dir, &name, &requirement, None).map_err(|_| error)?
        }
    };
    let manifest = super::get(state_dir, &name, &version, Some(found))?;
    Ok(format!(
        "{name}@{version}:{}",
        super::manifest_digest(&manifest)
    ))
}
