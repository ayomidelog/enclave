//! Starting many workspaces in coordinated phases instead of one thread per item.
//!
//! Per-item threads each pay the full durability sequence (a reserve mutation,
//! a commit mutation, two journal fsyncs) plus a firewall listing, all of it
//! serialized on shared locks. The driver runs the batch as phases: ensure
//! every item exists in parallel, then one reserve mutation, one combined
//! firewall install, launches in parallel, one commit mutation, then run
//! commands in parallel. Each item still journals under its own id and reports
//! its own outcome, and every failure path matches the single start.

use super::batch::existing_workspace_update;
use super::create::parse_workspace_create;
use super::*;
use std::collections::BTreeSet;

/// One item's state as it marches through the phases.
struct BatchItem {
    index: usize,
    spec: Value,
    sandbox_param: String,
    name_param: String,
    start_requested: bool,
    /// True when phase one created the workspace rather than updating it.
    created: bool,
    previous_state: String,
    target: Option<ResolvedTarget>,
    journal: Option<crate::operation::Journal>,
    reserved_ip: Option<String>,
    launched: Option<LaunchedRuntime>,
    metadata: Option<workspace::WorkspaceMetadata>,
    /// Whether phase nine spawned this item's run command.
    ran: bool,
    /// A prepared create awaiting the batch commit.
    prepared: Option<workspace::WorkspaceMetadata>,
    /// A finished response, for items that resolve without launching.
    early_done: Option<Value>,
    /// Terminal failure, rendered per index like the single path.
    error: Option<String>,
}

#[derive(Clone)]
struct ResolvedTarget {
    sandbox_id: String,
    workspace_id: String,
    sandbox_snapshot: crate::sandbox::SandboxMetadata,
    workspace_snapshot: workspace::WorkspaceMetadata,
}

struct LaunchedRuntime {
    started: workspace::WorkspaceRuntimeStart,
    prepared: workspace::WorkspaceMetadata,
}

pub(in crate::daemon::dispatch) fn dispatch_workspace_start_many_phased(
    specs: Vec<Value>,
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
    services: &crate::daemon::services::DaemonServices,
    workers: usize,
) -> Result<Value> {
    let _timer = crate::perf::Timer::new("workspace.start_many.total");
    let project = crate::project::current();
    let cancel_token = crate::operation::cancellation_token();
    let actor = crate::operation::actor();
    let peer = crate::operation::peer();
    let connection = crate::operation::connection();

    // Phase zero parses the specs without touching the registry: anything that
    // cannot name its target fails here, exactly as the single path's
    // parameter checks fail it.
    let mut items: Vec<BatchItem> = specs
        .into_iter()
        .enumerate()
        .map(|(index, spec)| {
            let parsed = (|| {
                let sandbox = require_param_str(&spec, &["sandbox_id"])?;
                let name = require_param_str(&spec, &["name"])?;
                Ok::<_, anyhow::Error>((sandbox.to_string(), name.to_string()))
            })();
            match parsed {
                Ok((sandbox_param, name_param)) => BatchItem {
                    index,
                    start_requested: spec.get("start").and_then(Value::as_bool).unwrap_or(true),
                    spec,
                    sandbox_param,
                    name_param,
                    created: false,
                    previous_state: String::new(),
                    target: None,
                    journal: None,
                    reserved_ip: None,
                    launched: None,
                    metadata: None,
                    ran: false,
                    prepared: None,
                    early_done: None,
                    error: None,
                },
                Err(error) => BatchItem {
                    index,
                    start_requested: true,
                    spec: Value::Null,
                    sandbox_param: String::new(),
                    name_param: String::new(),
                    created: false,
                    previous_state: String::new(),
                    target: None,
                    journal: None,
                    reserved_ip: None,
                    launched: None,
                    metadata: None,
                    ran: false,
                    prepared: None,
                    early_done: None,
                    error: Some(format!("{error:#}")),
                },
            }
        })
        .collect();

    // Phase one ensures every item exists: parse and prepare each create in
    // parallel (directories, files, storage), update in place the records
    // that already exist, then insert every prepared record in one registry
    // mutation. The start half of the single path runs in the phases below.
    {
        let _timer = crate::perf::Timer::new("workspace.start_many.ensure");
        // One registry snapshot per distinct sandbox for the whole batch:
        // prepare only reads it (commit rechecks name/budget under the
        // lock), so eight items no longer take eight lock acquisitions
        // and fingerprint checks to read the same sandbox record.
        let sandbox_snapshots: std::sync::Arc<
            std::sync::Mutex<
                std::collections::HashMap<String, std::sync::Arc<crate::registry::RegistrySandbox>>,
            >,
        > = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let state_dir = config.state_dir.clone();
        items = crate::parallel::map_bounded(items, workers, |mut item| {
            let _project = crate::project::ProjectScope::enter(Some(&project));
            let _cancel = crate::operation::CancellationScope::enter(cancel_token.clone());
            crate::operation::set_actor(actor);
            crate::operation::set_peer(peer);
            crate::operation::set_connection(connection);
            if item.error.is_some() {
                return item;
            }
            let prepared = parse_workspace_create(&item.spec).and_then(|parsed| {
                let entry = {
                    let mut snapshots = sandbox_snapshots
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match snapshots.get(&parsed.sandbox_id) {
                        Some(entry) => std::sync::Arc::clone(entry),
                        None => {
                            let resolved =
                                crate::registry::with_registry(&state_dir, |registry| {
                                    let sandbox_id = crate::sandbox::resolve_sandbox_id(
                                        registry,
                                        &parsed.sandbox_id,
                                    )?;
                                    let entry =
                                        registry.sandboxes.get(&sandbox_id).ok_or_else(|| {
                                            anyhow::anyhow!("sandbox '{}' not found", sandbox_id)
                                        })?;
                                    Ok(std::sync::Arc::new(entry.clone()))
                                })?;
                            snapshots.insert(parsed.sandbox_id.clone(), resolved);
                            snapshots
                                .get(&parsed.sandbox_id)
                                .cloned()
                                .expect("just inserted")
                        }
                    }
                };
                workspace::prepare_workspace_create_resolved(
                    &state_dir,
                    &entry,
                    &parsed.name,
                    parsed.options,
                )
            });
            match prepared {
                Ok(metadata) => item.prepared = Some(metadata),
                Err(error) => {
                    fallback_to_update(&mut item, config, port_publisher, error);
                }
            }
            item
        })
        .into_iter()
        .map(|item| item.expect("workspace batch item did not complete"))
        .collect();

        // One commit for every prepared record, with the single-create
        // budget/conflict checks applied sequentially inside the lock.
        let commit_order: Vec<usize> = items
            .iter()
            .filter(|item| item.prepared.is_some())
            .map(|item| item.index)
            .collect();
        if !commit_order.is_empty() {
            let prepared_records: Vec<workspace::WorkspaceMetadata> = commit_order
                .iter()
                .filter_map(|index| {
                    items
                        .iter()
                        .find(|item| item.index == *index)
                        .and_then(|item| item.prepared.clone())
                })
                .collect();
            let committed =
                workspace::commit_prepared_creates(&config.state_dir, &prepared_records);
            for (index, result) in commit_order.into_iter().zip(committed) {
                let Some(item) = items.iter_mut().find(|item| item.index == index) else {
                    continue;
                };
                let prepared = item.prepared.take().expect("committed item was prepared");
                match result {
                    Ok(metadata) => {
                        crate::fsutil::remove_creation_marker(std::path::Path::new(
                            &metadata.workspace_path,
                        ));
                        item.created = true;
                        if !item.start_requested {
                            item.early_done = match serde_json::to_value(&metadata) {
                                Ok(value) => Some(with_transition(
                                    value,
                                    ABSENT,
                                    workspace::WorkspaceStatus::Stopped.as_str(),
                                )),
                                Err(error) => {
                                    item.error = Some(format!("{error:#}"));
                                    None
                                }
                            };
                        }
                    }
                    Err(error) => {
                        // Mirror the single create: release the prepared
                        // storage and directory before reporting failure.
                        let _ = workspace::ensure_workspace_storage_unmounted(&prepared);
                        let _ = std::fs::remove_dir_all(&prepared.workspace_path);
                        fallback_to_update(
                            item,
                            config,
                            port_publisher,
                            error.context("failed to commit workspace metadata"),
                        );
                    }
                }
            }
        }
    }

    // Phase two resolves every start target and runs the pre-start hooks. A
    // record that already says running is answered from its live runtime, like
    // the single start, and joins the run phase without launching.
    //
    // A spec with start=false still starts when the workspace already existed:
    // the single path's update branch hands it to the target start, which does
    // not consult the flag. Only a freshly created workspace honors it.
    {
        let _timer = crate::perf::Timer::new("workspace.start_many.resolve");
        for item in items
            .iter_mut()
            .filter(|item| item.error.is_none() && item.early_done.is_none())
        {
            if !item.start_requested && item.created {
                continue;
            }
            let resolved = workspace::resolve_start_target(
                &config.state_dir,
                &item.sandbox_param,
                &item.name_param,
            );
            let (sandbox_id, workspace_id, sandbox_snapshot, mut workspace_snapshot) =
                match resolved {
                    Ok(target) => target,
                    Err(error) => {
                        item.error = Some(format!("{error:#}"));
                        continue;
                    }
                };
            item.previous_state =
                workspace_state_before(&config.state_dir, &item.sandbox_param, &item.name_param);
            if workspace_snapshot.status == workspace::WorkspaceStatus::Running {
                match workspace::refresh_live_runtime(
                    &config.state_dir,
                    &sandbox_id,
                    &workspace_snapshot,
                ) {
                    Ok(Some(metadata)) => {
                        item.metadata = Some(metadata);
                        continue;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        item.error = Some(format!("{error:#}"));
                        continue;
                    }
                }
                if let Err(error) = workspace::release_dead_runtime(
                    &config.state_dir,
                    &sandbox_id,
                    &workspace_id,
                    &mut workspace_snapshot,
                ) {
                    item.error = Some(format!("{error:#}"));
                    continue;
                }
            }
            item.target = Some(ResolvedTarget {
                sandbox_id,
                workspace_id,
                sandbox_snapshot,
                workspace_snapshot,
            });
        }
        // The pre-start hook runs before anything is reserved, concurrently:
        // each item fails on its own hook error like the single path.
        // Already-running items hook too: the single path hooks before it
        // learns the runtime is live.
        let hook_targets: Vec<(usize, String, workspace::WorkspaceMetadata)> = items
            .iter()
            .filter(|item| {
                item.error.is_none() && (item.target.is_some() || item.metadata.is_some())
            })
            .map(|item| {
                let snapshot = item
                    .target
                    .as_ref()
                    .map(|target| target.workspace_snapshot.clone())
                    .or_else(|| item.metadata.clone())
                    .expect("filtered");
                (item.index, item.sandbox_param.clone(), snapshot)
            })
            .collect();
        let hook_errors = std::thread::scope(|scope| {
            hook_targets
                .into_iter()
                .map(|(index, sandbox_param, snapshot)| {
                    let project = project.clone();
                    scope.spawn(move || {
                        let _project = crate::project::ProjectScope::enter(Some(&project));
                        crate::plugin::lifecycle::pre(
                            &config.state_dir,
                            "pre_start",
                            &crate::plugin::lifecycle::Target::for_workspace(
                                &sandbox_param,
                                &snapshot,
                            ),
                            json!({}),
                        )
                        .err()
                        .map(|error| (index, format!("{error:#}")))
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect::<Vec<_>>()
        });
        for (index, error) in hook_errors {
            if let Some(item) = items.iter_mut().find(|item| item.index == index) {
                item.error = Some(error);
                item.target = None;
                item.metadata = None;
            }
        }
    }

    if let Err(error) = crate::operation::check_cancelled() {
        cancel_pending_items(&mut items, &config.state_dir, &format!("{error:#}"));
        return render_batch_output(items);
    }

    // Phase three opens every item's journal concurrently. A journal that fails
    // here fails only its item: nothing is reserved yet, so there is nothing
    // to give back.
    {
        let _timer = crate::perf::Timer::new("workspace.start_many.journals");
        let journal_targets: Vec<(usize, String, String)> = items
            .iter()
            .filter(|item| item.error.is_none() && item.target.is_some())
            .map(|item| {
                let target = item.target.as_ref().expect("filtered");
                (
                    item.index,
                    target.sandbox_id.clone(),
                    target.workspace_id.clone(),
                )
            })
            .collect();
        let journals = std::thread::scope(|scope| {
            journal_targets
                .into_iter()
                .map(|(index, sandbox_id, workspace_id)| {
                    let project = project.clone();
                    scope.spawn(move || {
                        let _project = crate::project::ProjectScope::enter(Some(&project));
                        // Fresh id per item, like the single path's worker threads:
                        // sharing the request id would collapse every item onto
                        // one journal file.
                        (
                            index,
                            workspace::begin_start_journal(
                                &config.state_dir,
                                &sandbox_id,
                                &workspace_id,
                                None,
                            ),
                        )
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect::<Vec<_>>()
        });
        for (index, journal) in journals {
            let Some(item) = items.iter_mut().find(|item| item.index == index) else {
                continue;
            };
            match journal {
                Ok(journal) => item.journal = Some(journal),
                Err(error) => {
                    item.error = Some(format!("{error:#}"));
                    item.target = None;
                }
            }
        }
    }

    // Phase four reserves every journaled target in one registry mutation. A
    // target the reservation refuses fails its journal, like the single path.
    let mut failed_journals: Vec<(crate::operation::Journal, String)> = Vec::new();
    {
        let reserve_targets: Vec<(usize, String, String)> = items
            .iter()
            .filter(|item| item.error.is_none() && item.journal.is_some())
            .map(|item| {
                let target = item.target.as_ref().expect("journaled target resolves");
                (
                    item.index,
                    target.sandbox_id.clone(),
                    target.workspace_id.clone(),
                )
            })
            .collect();
        let refs: Vec<(&str, &str)> = reserve_targets
            .iter()
            .map(|(_, sandbox_id, workspace_id)| (sandbox_id.as_str(), workspace_id.as_str()))
            .collect();
        let reserved = workspace::mark_workspaces_starting(&config.state_dir, &refs);
        for ((index, _, _), result) in reserve_targets.into_iter().zip(reserved) {
            let Some(item) = items.iter_mut().find(|item| item.index == index) else {
                continue;
            };
            match result {
                Ok(ip) => item.reserved_ip = Some(ip),
                Err(error) => {
                    item.error = Some(format!("{error:#}"));
                    if let Some(journal) = item.journal.take() {
                        failed_journals.push((journal, item.error.clone().expect("set")));
                    }
                    item.target = None;
                }
            }
        }
    }
    fail_journals_concurrently(failed_journals, &project);

    // Phase five installs every reserved target's firewall rules in one pass,
    // before any interface exists. When the combined install fails, the items
    // install their own rules during launch, which is exactly the single path.
    let mut skip_anti_spoof = false;
    {
        let _timer = crate::perf::Timer::new("workspace.start_many.rules");
        let rule_targets: Vec<(String, String, String)> = items
            .iter()
            .filter(|item| item.error.is_none() && item.reserved_ip.is_some())
            .filter_map(|item| {
                let target = item.target.as_ref()?;
                let ip = item.reserved_ip.as_ref()?;
                crate::network::ipam::parse_host_octet(ip).map(|octet| {
                    let (veth_host, _) =
                        crate::network::veth::veth_names(octet, &target.workspace_id);
                    (veth_host, ip.clone(), target.workspace_id.clone())
                })
            })
            .collect();
        if !rule_targets.is_empty() {
            // Shared host networking (bridge + NAT) is ensured once here on
            // the driver thread, so parallel launches do not queue on its
            // setup lock: each item then takes the ready fast path.
            if let Err(error) = crate::network::ensure_host_networking() {
                tracing::warn!(
                    "batched host networking setup failed, items will retry per workspace: {error:#}"
                );
            }
            let refs: Vec<(&str, &str, &str)> = rule_targets
                .iter()
                .map(|(veth, ip, id)| (veth.as_str(), ip.as_str(), id.as_str()))
                .collect();
            match crate::network::nat::ensure_workspaces_anti_spoofing(&refs) {
                Ok(()) => skip_anti_spoof = true,
                Err(error) => tracing::warn!(
                    "batched anti-spoofing install failed, installing per workspace: {error:#}"
                ),
            }
        }
    }

    if let Err(error) = crate::operation::check_cancelled() {
        cancel_pending_items(&mut items, &config.state_dir, &format!("{error:#}"));
        return render_batch_output(items);
    }

    // Phase six launches every reserved target in parallel. Launch and persist
    // failures roll back exactly like the single path, per item.
    {
        let _timer = crate::perf::Timer::new("workspace.start_many.launch");
        items = crate::parallel::map_bounded(items, workers, |mut item| {
            let _project = crate::project::ProjectScope::enter(Some(&project));
            let _cancel = crate::operation::CancellationScope::enter(cancel_token.clone());
            crate::operation::set_actor(actor);
            crate::operation::set_peer(peer);
            crate::operation::set_connection(connection);
            if item.error.is_some() || item.reserved_ip.is_none() {
                return item;
            }
            let target = item.target.as_ref().expect("reserved target resolves");
            let mut journal = item.journal.take().expect("reserved target journals");
            let launched = (|| {
                let started = match workspace::launch_started_runtime(
                    &config.state_dir,
                    &mut journal,
                    &target.sandbox_snapshot,
                    &target.workspace_snapshot,
                    config.workspace_apparmor_profile.as_deref(),
                    config.workspace_selinux_label.as_deref(),
                    item.reserved_ip.as_ref().expect("checked"),
                    skip_anti_spoof,
                ) {
                    Ok(started) => started,
                    Err(error) => {
                        let _ = workspace::mark_workspace_start_failed(
                            &config.state_dir,
                            &target.sandbox_id,
                            &target.workspace_id,
                        );
                        let _ = journal.fail(format!("{error:#}"));
                        return Err(error);
                    }
                };
                if let Err(error) = journal.phase("commit_runtime_metadata") {
                    let _ = workspace::mark_workspace_start_failed(
                        &config.state_dir,
                        &target.sandbox_id,
                        &target.workspace_id,
                    );
                    let _ = journal.fail(format!("{error:#}"));
                    return Err(error);
                }
                let prepared = match workspace::persist_started_workspace_runtime(
                    &target.workspace_snapshot,
                    &started,
                ) {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        return Err(workspace::rollback_uncommitted_start(
                            &config.state_dir,
                            journal,
                            &target.sandbox_snapshot,
                            &target.workspace_snapshot,
                            &started,
                            error,
                        ));
                    }
                };
                Ok::<_, anyhow::Error>((started, prepared, journal))
            })();
            match launched {
                Ok((started, prepared, journal)) => {
                    item.journal = Some(journal);
                    item.launched = Some(LaunchedRuntime { started, prepared });
                }
                Err(error) => {
                    item.error = Some(format!("{error:#}"));
                    item.target = None;
                    item.journal = None;
                    item.reserved_ip = None;
                }
            }
            item
        })
        .into_iter()
        .map(|item| item.expect("workspace batch item did not complete"))
        .collect();
    }

    // Phase seven commits every launched runtime in one registry mutation. A
    // commit the registry refuses rolls back exactly like the single path.
    {
        // The commit borrows each prepared record; the borrow ends when the
        // call returns, before the results below mutate the items.
        let order: Vec<usize> = items
            .iter()
            .filter(|item| item.error.is_none() && item.launched.is_some())
            .map(|item| item.index)
            .collect();
        let committed = {
            let mut refs = Vec::with_capacity(order.len());
            for index in &order {
                let item = items
                    .iter()
                    .find(|item| item.index == *index)
                    .expect("ordered");
                let target = item.target.as_ref().expect("launched target resolves");
                let launched = item.launched.as_ref().expect("filtered");
                refs.push(workspace::StartedCommit {
                    sandbox_id: target.sandbox_id.as_str(),
                    workspace_id: target.workspace_id.as_str(),
                    prepared: &launched.prepared,
                });
            }
            workspace::commit_started_workspaces(&config.state_dir, &refs)
        };
        for (index, result) in order.into_iter().zip(committed) {
            let Some(item) = items.iter_mut().find(|item| item.index == index) else {
                continue;
            };
            match result {
                Ok(metadata) => {
                    item.metadata = Some(metadata);
                    item.launched = None;
                }
                Err(error) => {
                    let target = item.target.clone().expect("launched target resolves");
                    let launched = item.launched.take().expect("filtered");
                    let journal = item.journal.take().expect("launched target journals");
                    let failure = workspace::rollback_commit_failed_start(
                        &config.state_dir,
                        journal,
                        &target.sandbox_snapshot,
                        &target.workspace_snapshot,
                        &launched.started,
                        error,
                    );
                    item.error = Some(format!("{failure:#}"));
                    item.target = None;
                    item.reserved_ip = None;
                }
            }
        }
    }

    // Phase eight closes every committed start: journals succeed concurrently,
    // one touch stamps every update-path item, discovery refreshes once per
    // sandbox, the mesh reconciles once, and ports plus the post-start hook
    // run per item like the single path.
    {
        let _timer = crate::perf::Timer::new("workspace.start_many.finish");
        let mut journals = Vec::new();
        for item in items
            .iter_mut()
            .filter(|item| item.error.is_none() && item.metadata.is_some())
        {
            if let Some(journal) = item.journal.take() {
                journals.push((item.index, journal));
            }
        }
        let succeeded = std::thread::scope(|scope| {
            journals
                .into_iter()
                .map(|(index, journal)| {
                    let project = project.clone();
                    scope.spawn(move || {
                        let _project = crate::project::ProjectScope::enter(Some(&project));
                        let _timer = crate::perf::Timer::new("workspace.start.journal_succeed");
                        (
                            index,
                            journal.succeed().err().map(|error| format!("{error:#}")),
                        )
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect::<Vec<_>>()
        });
        for (index, failure) in succeeded {
            if let Some(failure) = failure {
                // The registry commit already landed: the start stands, and the
                // journal error is reported like the single path reports it.
                if let Some(item) = items.iter_mut().find(|item| item.index == index) {
                    item.error = Some(failure);
                }
            }
        }
        // Update-path items stamp a Request touch; created items were already
        // stamped when their record was written.
        let touches: Vec<(String, String)> = items
            .iter()
            .filter(|item| item.error.is_none() && item.metadata.is_some() && !item.created)
            .filter_map(|item| {
                item.metadata
                    .as_ref()
                    .map(|metadata| (metadata.sandbox_id.clone(), metadata.id.clone()))
            })
            .collect();
        if !touches.is_empty() {
            let refs: Vec<(&str, &str, workspace::ActivityKind)> = touches
                .iter()
                .map(|(sandbox_id, workspace_id)| {
                    (
                        sandbox_id.as_str(),
                        workspace_id.as_str(),
                        workspace::ActivityKind::Request,
                    )
                })
                .collect();
            if let Err(error) = workspace::touch_activities(&config.state_dir, &refs) {
                tracing::warn!("batched start touches failed: {error:#}");
            }
        }
        let sandboxes: BTreeSet<String> = items
            .iter()
            .filter(|item| item.error.is_none() && item.metadata.is_some())
            .filter_map(|item| {
                item.metadata
                    .as_ref()
                    .map(|metadata| metadata.sandbox_id.clone())
            })
            .collect();
        for sandbox_id in &sandboxes {
            let _timer = crate::perf::Timer::new("workspace.start.services_refresh");
            if let Err(error) =
                workspace::services::refresh_sandbox_services(&config.state_dir, sandbox_id)
            {
                tracing::warn!(
                    "failed to refresh service discovery for sandbox '{sandbox_id}': {error:#}"
                );
            }
        }
        if !sandboxes.is_empty() {
            let _timer = crate::perf::Timer::new("workspace.start.mesh_reconcile");
            if let Err(error) = crate::network::mesh::reconcile_if_linked(&config.state_dir) {
                tracing::warn!("failed to reconcile mesh links: {error:#}");
            }
        }
        // Ports and the post-start hook stay per item: both can fail per item
        // (ports) or need per-item targets (hooks), like the single path.
        for item in items
            .iter_mut()
            .filter(|item| item.error.is_none() && item.metadata.is_some())
        {
            let metadata = item.metadata.as_ref().expect("filtered").clone();
            let with_ports = match ensure_workspace_ports_started(
                &config.state_dir,
                &metadata,
                port_publisher,
            ) {
                Ok(metadata) => metadata,
                Err(error) => {
                    item.error = Some(format!("{error:#}"));
                    continue;
                }
            };
            crate::plugin::lifecycle::post(
                &config.state_dir,
                "post_start",
                &crate::plugin::lifecycle::Target::for_workspace(&item.sandbox_param, &with_ports),
                json!({ "state": "running" }),
            );
            item.metadata = Some(with_ports);
        }
        // Per-item responses carry the pre-start state, like both single paths.
        for item in items
            .iter_mut()
            .filter(|item| item.error.is_none() && item.metadata.is_some())
        {
            let metadata = item.metadata.as_ref().expect("filtered");
            let previous = if item.created {
                ABSENT.to_string()
            } else {
                item.previous_state.clone()
            };
            match serde_json::to_value(metadata) {
                Ok(value) => {
                    item.early_done = Some(with_transition(
                        value,
                        previous,
                        workspace::WorkspaceStatus::Running.as_str(),
                    ));
                }
                Err(error) => item.error = Some(format!("{error:#}")),
            }
        }
    }

    if let Err(error) = crate::operation::check_cancelled() {
        cancel_pending_items(&mut items, &config.state_dir, &format!("{error:#}"));
        return render_batch_output(items);
    }

    // Phase nine runs every item's run command in parallel. A run that fails
    // fails its item after the start already committed, like the single path.
    {
        let _timer = crate::perf::Timer::new("workspace.start_many.run");
        items = crate::parallel::map_bounded(items, workers, |mut item| {
            let _project = crate::project::ProjectScope::enter(Some(&project));
            let _cancel = crate::operation::CancellationScope::enter(cancel_token.clone());
            crate::operation::set_actor(actor);
            crate::operation::set_peer(peer);
            crate::operation::set_connection(connection);
            if item.error.is_some() || item.early_done.is_none() {
                return item;
            }
            let Some(run_command) = item.spec.get("run").and_then(Value::as_str) else {
                return item;
            };
            let run_result = (|| {
                // Started items run against their committed record; an unstarted
                // create-only item runs against its create response, exactly as
                // the single path parses the same response value.
                let metadata = match item.metadata.clone() {
                    Some(metadata) => metadata,
                    None => serde_json::from_value(item.early_done.clone().expect("checked"))?,
                };
                let job = workspace::spawn_workspace_command_detached(
                    &config.state_dir,
                    &metadata,
                    "/home",
                    &["sh".to_string(), "-c".to_string(), run_command.to_string()],
                    item.spec.get("run_ttl_secs").and_then(Value::as_u64),
                    item.spec
                        .get("run_keep_running")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    Arc::clone(&services.activity),
                    false,
                )
                .with_context(|| {
                    format!(
                        "failed to launch run command for workspace '{}'",
                        metadata.name
                    )
                })?;
                services.activity.update_job(job);
                Ok::<_, anyhow::Error>(())
            })();
            if let Err(error) = run_result {
                item.error = Some(format!("{error:#}"));
                item.early_done = None;
            } else {
                item.ran = true;
            }
            item
        })
        .into_iter()
        .map(|item| item.expect("workspace batch item did not complete"))
        .collect();
    }

    // One stamp for every spawned run, in place of the per-spawn touch the
    // single path pays.
    {
        let touches: Vec<(String, String)> = items
            .iter()
            .filter(|item| item.error.is_none() && item.ran)
            .filter_map(|item| {
                if let Some(metadata) = item.metadata.as_ref() {
                    return Some((metadata.sandbox_id.clone(), metadata.id.clone()));
                }
                // A create-only item that ran has no committed record; its ids
                // live in the create response the run already parsed.
                item.early_done.as_ref().and_then(|done| {
                    let sandbox_id = done.get("sandbox_id")?.as_str()?.to_string();
                    let id = done.get("id")?.as_str()?.to_string();
                    Some((sandbox_id, id))
                })
            })
            .collect();
        if !touches.is_empty() {
            let refs: Vec<(&str, &str, workspace::ActivityKind)> = touches
                .iter()
                .map(|(sandbox_id, workspace_id)| {
                    (
                        sandbox_id.as_str(),
                        workspace_id.as_str(),
                        workspace::ActivityKind::Process,
                    )
                })
                .collect();
            if let Err(error) = workspace::touch_activities(&config.state_dir, &refs) {
                tracing::warn!("batched run touches failed: {error:#}");
            }
        }
    }

    render_batch_output(items)
}

/// The single path's retry: a create that failed because the workspace
/// already exists updates the existing record instead; any other failure is
/// the item's error.
fn fallback_to_update(
    item: &mut BatchItem,
    config: &DaemonConfig,
    port_publisher: &Arc<PortPublisher>,
    error: anyhow::Error,
) {
    let exists = workspace::list_workspaces(&config.state_dir, Some(&item.sandbox_param))
        .map(|list| {
            list.iter().any(|candidate| {
                candidate.name == item.name_param || candidate.id == item.name_param
            })
        })
        .unwrap_or(false);
    if !exists {
        item.error = Some(format!("{error:#}"));
        return;
    }
    let update = existing_workspace_update(&item.spec, &item.sandbox_param, &item.name_param);
    if let Err(error) = dispatch_workspace_update(&update, config, port_publisher) {
        item.error = Some(format!("{error:#}"));
    }
}

/// Fail journals concurrently: each is an independent durable write.
fn fail_journals_concurrently(journals: Vec<(crate::operation::Journal, String)>, project: &str) {
    if journals.is_empty() {
        return;
    }
    std::thread::scope(|scope| {
        for (journal, error) in journals {
            scope.spawn(move || {
                let _project = crate::project::ProjectScope::enter(Some(project));
                let _ = journal.fail(error);
            });
        }
    });
}

/// Fail every item that has not finished, release every reservation, and fail
/// every open journal, when the batch is cancelled between phases.
fn cancel_pending_items(items: &mut [BatchItem], state_dir: &std::path::Path, error: &str) {
    let mut journals = Vec::new();
    let mut reserved = Vec::new();
    for item in items
        .iter_mut()
        .filter(|item| item.error.is_none() && item.early_done.is_none() && item.metadata.is_none())
    {
        item.error = Some(error.to_string());
        if let Some(journal) = item.journal.take() {
            journals.push((journal, error.to_string()));
        }
        if let (Some(target), Some(_)) = (item.target.as_ref(), item.reserved_ip.as_ref()) {
            reserved.push((target.sandbox_id.clone(), target.workspace_id.clone()));
        }
        item.target = None;
        item.launched = None;
    }
    fail_journals_concurrently(journals, &crate::project::current());
    let refs: Vec<(&str, &str)> = reserved
        .iter()
        .map(|(sandbox_id, workspace_id)| (sandbox_id.as_str(), workspace_id.as_str()))
        .collect();
    workspace::reset_workspaces_to_stopped(state_dir, &refs);
}

fn render_batch_output(items: Vec<BatchItem>) -> Result<Value> {
    let mut output = Vec::with_capacity(items.len());
    for item in items {
        if let Some(error) = item.error {
            output.push(json!({
                "index": item.index,
                "ok": false,
                "error": error,
            }));
        } else if let Some(done) = item.early_done {
            output.push(json!({
                "index": item.index,
                "ok": true,
                "result": done,
            }));
        } else {
            output.push(json!({
                "index": item.index,
                "ok": false,
                "error": "workspace batch item did not complete",
            }));
        }
    }
    Ok(Value::Array(output))
}
