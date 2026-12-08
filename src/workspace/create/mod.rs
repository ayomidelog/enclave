//! Creating a workspace.
//!
//! Creation is three steps: validating the definition, preparing the host
//! state the workspace will own, and committing the record. The definition
//! rules live in the definition module, the host-side preparation in the
//! home module, and this one holds the entry points and the order they run
//! in.

mod definition;
mod home;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use uuid::Uuid;

use crate::registry::{with_registry, with_registry_mut};
use crate::sandbox::{effective_rootfs_path, resolve_sandbox_id, SandboxStatus};

use super::ports::PublishedPortSpec;
use super::types::{NamespaceRefs, WorkspaceLimits, WorkspaceMetadata, WorkspaceStatus};

use definition::generate_workspace_id;
use home::{ensure_home_base_skeleton, resolve_home_mount_source};

// Reached by the workspace session and update paths, and by the create tests.
pub(crate) use definition::{
    normalize_auth_providers, normalize_env_tokens, normalize_owner, validate_name,
};
pub(crate) use home::ensure_traversable_directory_permissions;

/// The disk the sandbox's workspaces have already been promised.
///
/// Every workspace with a managed allocation holds it whether or not its runtime is
/// running, because the image file exists at that size on the host. A sandbox budget
/// is measured against this, so a stopped workspace still counts.
pub(crate) fn sandbox_workspace_disk_bytes(sandbox: &crate::registry::RegistrySandbox) -> u64 {
    sandbox
        .workspaces
        .values()
        .filter_map(|workspace| workspace.limits.disk_bytes)
        .fold(0u64, u64::saturating_add)
}

/// The same total, less one workspace's own allocation.
///
/// A resize replaces an existing allocation rather than adding to it, so measuring
/// the budget on the other workspaces is what keeps a workspace from being charged
/// for both the size it has and the size it is asking for.
pub(crate) fn sandbox_workspace_disk_bytes_excluding(
    sandbox: &crate::registry::RegistrySandbox,
    workspace_id: &str,
) -> u64 {
    sandbox
        .workspaces
        .values()
        .filter(|workspace| workspace.id != workspace_id)
        .filter_map(|workspace| workspace.limits.disk_bytes)
        .fold(0u64, u64::saturating_add)
}

#[derive(Debug, Clone, Default)]
pub struct WorkspaceCreateOptions {
    pub limits: WorkspaceLimits,
    pub home_mount_source: Option<String>,
    pub auth_providers: Vec<String>,
    pub owner: Option<String>,
    pub env_tokens: Vec<String>,
    pub published_ports: Vec<PublishedPortSpec>,
    pub clear_tmp_on_restart: bool,
    pub keep_running: bool,
    pub idle_stop_after_secs: Option<u64>,
    pub destroy_after_secs: Option<u64>,
    pub snapshot_policy: crate::workspace::WorkspaceSnapshotPolicy,
    pub cloned_from: Option<crate::workspace::ClonedFrom>,
    pub template: Option<crate::workspace::TemplateRef>,
    pub network_policy: crate::network::policy::WorkspaceNetworkPolicy,
    /// New-model bundle plus preset provenance. Stored beside (not instead
    /// of) the legacy policy; the start hook applies it, so creation never
    /// touches the kernel or `netd`.
    pub netpolicy: Option<(
        enclave_netpolicy::compiler::RawPolicyBundle,
        Option<crate::network::policy_doc::PresetRef>,
    )>,
}

pub fn create_workspace(
    state_dir: &Path,
    sandbox_selector: &str,
    name: &str,
    limits: WorkspaceLimits,
) -> Result<WorkspaceMetadata> {
    create_workspace_with_options(
        state_dir,
        sandbox_selector,
        name,
        WorkspaceCreateOptions {
            limits,
            ..WorkspaceCreateOptions::default()
        },
    )
}

/// Build everything a create needs except the registry record: validate,
/// claim and fill the workspace directory, write its files, and ready its
/// storage. The record lands in [`commit_prepared_creates`], which the batch
/// driver calls once for every item instead of once per item.
pub(crate) fn prepare_workspace_create(
    state_dir: &Path,
    sandbox_selector: &str,
    name: &str,
    options: WorkspaceCreateOptions,
) -> Result<WorkspaceMetadata> {
    validate_name(name)?;
    let sandbox_entry = with_registry(state_dir, |registry| {
        let sandbox_id = resolve_sandbox_id(registry, sandbox_selector)?;
        let sandbox_entry = registry
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", sandbox_id))?;
        Ok(sandbox_entry.clone())
    })?;
    prepare_workspace_create_resolved(state_dir, &sandbox_entry, name, options)
}

/// Prepare a create against an already-resolved sandbox snapshot.
///
/// The batch driver resolves each distinct sandbox once and shares the
/// snapshot across items instead of a registry lock acquisition (and
/// fingerprint check) per item. The snapshot's status/collision/budget
/// answers may be stale by commit time; commit_one_create rechecks name
/// and budget authoritatively under the lock, so a stale pass here fails
/// at commit rather than over-committing.
pub(crate) fn prepare_workspace_create_resolved(
    state_dir: &Path,
    sandbox_entry: &crate::registry::RegistrySandbox,
    name: &str,
    options: WorkspaceCreateOptions,
) -> Result<WorkspaceMetadata> {
    let WorkspaceCreateOptions {
        mut limits,
        home_mount_source,
        auth_providers,
        owner,
        env_tokens,
        published_ports,
        clear_tmp_on_restart,
        keep_running,
        idle_stop_after_secs,
        destroy_after_secs,
        snapshot_policy,
        cloned_from,
        template,
        network_policy,
        netpolicy,
    } = options;
    limits = limits.with_daemon_defaults();
    limits.validate()?;
    network_policy.validate()?;
    let auth_providers = normalize_auth_providers(auth_providers)?;
    let owner = normalize_owner(owner)?;
    let env_tokens = normalize_env_tokens(env_tokens)?;
    crate::workspace::validate_published_ports(&published_ports)?;
    crate::workspace::validate_workspace_storage_limits(
        home_mount_source.as_deref(),
        limits.disk_bytes,
    )?;

    if sandbox_entry.metadata.status != SandboxStatus::Running {
        bail!(
            "sandbox '{}' is stopped; start it before creating workspaces",
            sandbox_entry.metadata.id
        );
    }
    for existing in sandbox_entry.workspaces.values() {
        if existing.name == name {
            // Coded rather than plain: a name collision is a conflict, and the
            // caller that turns it into a suggestion has to be able to tell it
            // apart from a create that failed for another reason after it had
            // already recorded the workspace.
            return Err(crate::error::coded(
                crate::error::ErrorCode::Conflict,
                format!(
                    "workspace name '{}' already exists in sandbox '{}' (id: {}); \
                     choose a different name or use the existing workspace",
                    name, sandbox_entry.metadata.id, existing.id
                ),
            ));
        }
    }
    // A sandbox disk budget is enforced here, where the allocation is granted,
    // rather than checked later: a workspace that is created and only then found
    // to be over budget would have to be deleted to fix it.
    sandbox_entry.metadata.limits.check_disk_budget(
        sandbox_workspace_disk_bytes(sandbox_entry),
        limits.disk_bytes.unwrap_or(0),
    )?;
    let sandbox = &sandbox_entry.metadata;

    let workspace_id = generate_workspace_id(name);
    let sandbox_dir = PathBuf::from(&sandbox.sandbox_path);
    let workspaces_root = crate::fsutil::ensure_path_within(
        &sandbox_dir,
        Path::new(&sandbox.workspaces_path),
        "sandbox workspaces root",
    )?;
    let workspace_dir = crate::fsutil::ensure_path_within(
        &workspaces_root,
        &workspaces_root.join(&workspace_id),
        "workspace directory",
    )?;
    let filesystem_dir = workspace_dir.join("fs");
    let overlay_upper = workspace_dir.join("home-upper");
    let overlay_work = workspace_dir.join("home-work");
    let overlay_merged = workspace_dir.join("home-merged");
    let namespaces_dir = workspace_dir.join("ns");
    let mount_ns_ref = namespaces_dir.join("mnt.ref");
    let pid_ns_ref = namespaces_dir.join("pid.ref");

    let create_result = (|| {
        // Claim the directory before filling it. `workspace.json` is written a few
        // steps later, and until it exists the directory looks like a leftover to
        // a concurrent repair, which would delete it mid-create. The claim has to
        // be in place at the instant the name becomes visible, which is what
        // `create_claimed_directory` guarantees by renaming a marked directory
        // into place.
        crate::fsutil::create_claimed_directory(state_dir, "workspace", &workspace_dir)?;
        fs::create_dir(&filesystem_dir)
            .with_context(|| format!("failed to create {}", filesystem_dir.display()))?;
        ensure_traversable_directory_permissions(&filesystem_dir)?;
        fs::create_dir(&overlay_upper)
            .with_context(|| format!("failed to create {}", overlay_upper.display()))?;
        fs::create_dir(&overlay_work)
            .with_context(|| format!("failed to create {}", overlay_work.display()))?;
        fs::create_dir(&overlay_merged)
            .with_context(|| format!("failed to create {}", overlay_merged.display()))?;
        fs::create_dir(&namespaces_dir)
            .with_context(|| format!("failed to create {}", namespaces_dir.display()))?;

        // BestEffort placeholders: the session launch rewrites both refs
        // with the real namespace paths before ready, so fsyncing the
        // "unassigned" content here is pure latency on every create.
        crate::fsutil::write_file_atomic_with(
            &mount_ns_ref,
            b"unassigned\n",
            0o600,
            crate::fsutil::Durability::BestEffort,
        )
        .with_context(|| format!("failed to write {}", mount_ns_ref.display()))?;
        crate::fsutil::write_file_atomic_with(
            &pid_ns_ref,
            b"unassigned\n",
            0o600,
            crate::fsutil::Durability::BestEffort,
        )
        .with_context(|| format!("failed to write {}", pid_ns_ref.display()))?;
        let home_base = crate::fsutil::ensure_path_within(
            &sandbox_dir,
            Path::new(&sandbox.home_base_path),
            "sandbox home base",
        )?;
        ensure_home_base_skeleton(&home_base)?;
        Ok::<(), anyhow::Error>(())
    })();
    if let Err(err) = create_result {
        if workspace_dir.exists() {
            // Preserve the original create error: a cleanup failure here
            // would mask the root cause behind a secondary message.
            if let Err(cleanup) = fs::remove_dir_all(&workspace_dir) {
                tracing::warn!(
                    "failed to clean up partial workspace at {}: {cleanup:#}",
                    workspace_dir.display()
                );
            }
        }
        return Err(err);
    }

    let preparation = (|| {
        let home_mount_source_path = resolve_home_mount_source(home_mount_source.as_deref())?;
        let metadata = WorkspaceMetadata {
            id: workspace_id.clone(),
            sandbox_id: sandbox.id.clone(),
            name: name.to_string(),
            created_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            last_request_at: Some(crate::workspace::activity_now()),
            last_process_activity_at: None,
            last_auto_snapshot_at: None,
            last_stopped_at: None,
            workspace_path: workspace_dir.to_string_lossy().to_string(),
            filesystem_path: filesystem_dir.to_string_lossy().to_string(),
            filesystem_mount_target: "/home".to_string(),
            home_mount_source_path,
            sandbox_rootfs_path: effective_rootfs_path(&sandbox),
            overlay_home_base_path: sandbox.home_base_path.clone(),
            overlay_home_upper_path: overlay_upper.to_string_lossy().to_string(),
            overlay_home_work_path: overlay_work.to_string_lossy().to_string(),
            overlay_home_merged_path: overlay_merged.to_string_lossy().to_string(),
            auth_providers: auth_providers.clone(),
            owner: owner.clone(),
            env_tokens: env_tokens.clone(),
            published_ports: published_ports.clone(),
            status: WorkspaceStatus::Stopped,
            runtime_pid: None,
            runtime_starttime_ticks: None,
            namespace_refs: NamespaceRefs {
                mount: mount_ns_ref.to_string_lossy().to_string(),
                pid: pid_ns_ref.to_string_lossy().to_string(),
            },
            limits: limits.clone(),
            clear_tmp_on_restart,
            keep_running,
            idle_stop_after_secs,
            destroy_after_secs,
            snapshot_policy,
            cloned_from,
            template,
            assigned_ip: None,
        };

        network_policy.write(&workspace_dir)?;
        if let Some((bundle, preset)) = netpolicy {
            crate::network::policy_doc::store_doc(
                state_dir,
                &workspace_dir,
                bundle,
                preset,
                enclave_netpolicy::policy::AdminFlags::default(),
            )?;
        }
        let metadata_path = workspace_dir.join("workspace.json");
        let metadata_raw = serde_json::to_string_pretty(&metadata)?;
        // BestEffort: the registry commit that follows is the durable
        // record (a crash before it sweeps this dir as unregistered);
        // fsyncing the projection here costs a serial latency per create.
        crate::fsutil::write_file_atomic_with(
            &metadata_path,
            metadata_raw.as_bytes(),
            0o600,
            crate::fsutil::Durability::BestEffort,
        )
        .with_context(|| {
            format!(
                "failed to write workspace metadata {}",
                metadata_path.display()
            )
        })?;
        let storage_result = {
            let _timer = crate::perf::Timer::new("workspace.create.storage");
            crate::workspace::create_workspace_storage(&metadata)
                .and_then(|()| crate::workspace::ensure_workspace_storage_ready(&metadata))
        };
        if let Err(err) = storage_result {
            let _ = crate::workspace::ensure_workspace_storage_unmounted(&metadata);
            return Err(err).with_context(|| {
                format!(
                    "failed to initialize workspace storage {}",
                    workspace_dir.display()
                )
            });
        }
        Ok::<WorkspaceMetadata, anyhow::Error>(metadata)
    })();
    let metadata = match preparation {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = fs::remove_dir_all(&workspace_dir);
            return Err(error);
        }
    };

    Ok(metadata)
}

/// Insert every prepared workspace record in one registry mutation.
///
/// Sequential inside the lock, so disk-budget and name-conflict checks see
/// each earlier insert: exactly the single-create guarantees, with one lock
/// hold and one save for the whole batch. Prepared records carry their
/// resolved sandbox id, so no selector resolution is needed here.
pub(crate) fn commit_prepared_creates(
    state_dir: &Path,
    prepared: &[WorkspaceMetadata],
) -> Vec<Result<WorkspaceMetadata>> {
    let _timer = crate::perf::Timer::new("workspace.create.commit");
    let committed = with_registry_mut(state_dir, |registry| {
        Ok(prepared
            .iter()
            .map(|metadata| commit_one_create(registry, metadata))
            .collect::<Vec<_>>())
    });
    match committed {
        Ok(results) => results,
        Err(error) => prepared
            .iter()
            .map(|_| Err(anyhow!("failed to commit workspace metadata: {error:#}")))
            .collect(),
    }
}

fn commit_one_create(
    registry: &mut crate::registry::Registry,
    metadata: &WorkspaceMetadata,
) -> Result<WorkspaceMetadata> {
    let sandbox_entry = registry
        .sandboxes
        .get_mut(&metadata.sandbox_id)
        .ok_or_else(|| anyhow!("sandbox '{}' not found", metadata.sandbox_id))?;
    if sandbox_entry.metadata.status != SandboxStatus::Running {
        bail!(
            "sandbox '{}' is stopped; start it before creating workspaces",
            sandbox_entry.metadata.id
        );
    }
    // The budget is enforced here, under the registry lock, and not only in
    // the read-only pre-check. The pre-check is a fast failure for the common
    // case; it cannot be authoritative, because two creates that both pass it
    // can both commit and leave the sandbox over budget. That is reachable
    // without racing anything: `workspace.start_many` runs its items in
    // parallel phases. Sequential inserts make each check see the last one.
    sandbox_entry.metadata.limits.check_disk_budget(
        sandbox_workspace_disk_bytes(sandbox_entry),
        metadata.limits.disk_bytes.unwrap_or(0),
    )?;
    if sandbox_entry
        .workspaces
        .values()
        .any(|existing| existing.name == metadata.name)
    {
        return Err(crate::error::coded(
            crate::error::ErrorCode::Conflict,
            format!(
                "workspace name '{}' already exists in sandbox '{}'",
                metadata.name, sandbox_entry.metadata.id
            ),
        ));
    }
    sandbox_entry
        .workspaces
        .insert(metadata.id.clone(), metadata.clone());
    Ok(metadata.clone())
}

pub fn create_workspace_with_options(
    state_dir: &Path,
    sandbox_selector: &str,
    name: &str,
    options: WorkspaceCreateOptions,
) -> Result<WorkspaceMetadata> {
    let _timer = crate::perf::Timer::new("workspace.create");
    let metadata = prepare_workspace_create(state_dir, sandbox_selector, name, options)?;
    let workspace_dir = PathBuf::from(&metadata.workspace_path);
    let committed = commit_prepared_creates(state_dir, std::slice::from_ref(&metadata))
        .into_iter()
        .next()
        .expect("one prepared record commits one result");
    let committed = match committed {
        Ok(committed) => committed,
        Err(err) => {
            let _ = crate::workspace::ensure_workspace_storage_unmounted(&metadata);
            let _ = fs::remove_dir_all(&workspace_dir);
            return Err(err.context("failed to commit workspace metadata"));
        }
    };
    crate::fsutil::remove_creation_marker(&workspace_dir);
    Ok(committed)
}

#[cfg(test)]
#[path = "../../../tests/src/workspace/create.rs"]
mod tests;
