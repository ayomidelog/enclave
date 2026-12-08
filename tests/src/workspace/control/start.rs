//! What a start owes when it is refused, and what it must leave alone.

use super::*;

/// Build a state directory holding one sandbox with one workspace, and the
/// workspace's directory on disk.
fn fixture(name: &str) -> (std::path::PathBuf, SandboxMetadata, WorkspaceMetadata) {
    let temp_dir = std::env::temp_dir().join(format!(
        "enclave-start-rollback-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&temp_dir);
    let sandbox = sandbox_metadata(&temp_dir);
    let workspace_dir = std::path::PathBuf::from(&sandbox.workspaces_path).join("workspace-id");
    let workspace = workspace_metadata(&sandbox, &workspace_dir, None);
    fs::create_dir_all(&workspace_dir).unwrap();
    fs::create_dir_all(&sandbox.sandbox_path).unwrap();

    let mut registry = crate::registry::Registry::default();
    let mut entry = crate::registry::RegistrySandbox {
        metadata: sandbox.clone(),
        workspaces: BTreeMap::new(),
    };
    entry
        .workspaces
        .insert(workspace.id.clone(), workspace.clone());
    registry.sandboxes.insert(sandbox.id.clone(), entry);
    crate::registry::save_registry_unlocked(&temp_dir, &registry).unwrap();

    (temp_dir, sandbox, workspace)
}

/// A directory left by a refused start is removed when its record is gone.
///
/// This is the shape the wipe/start race leaves: the launch writes the
/// workspace's own record, which creates the directory, and a destroy that has
/// already removed the record leaves that directory named by nothing. The
/// rollback is the last place that can notice, because the destroy has finished.
#[test]
fn a_refused_start_removes_a_directory_whose_record_is_gone() {
    let (state_dir, sandbox, workspace) = fixture("unregistered");
    let workspace_dir = std::path::PathBuf::from(&workspace.workspace_path);
    assert!(
        workspace_dir.is_dir(),
        "the fixture needs a directory to sweep"
    );

    // The destroy wins: the record goes, the directory stays.
    crate::registry::with_registry_mut(&state_dir, |registry| {
        if let Some(entry) = registry.sandboxes.get_mut(&sandbox.id) {
            entry.workspaces.remove(&workspace.id);
        }
        Ok(())
    })
    .unwrap();

    super::super::start::sweep_directory_of_unregistered_workspace(
        &state_dir, &sandbox, &workspace,
    );
    assert!(
        !workspace_dir.exists(),
        "a directory no record describes must not be left behind"
    );

    let _ = fs::remove_dir_all(state_dir);
}

/// A directory is kept when its record is still there.
///
/// The rollback runs on every failed start, including the ones that fail for a
/// reason of their own while the workspace is perfectly healthy. Removing the
/// directory then would delete a live workspace's files, so the sweep has to be
/// conditional on the record being gone and not on the start having failed.
#[test]
fn a_refused_start_keeps_a_directory_whose_record_survived() {
    let (state_dir, sandbox, workspace) = fixture("registered");
    let workspace_dir = std::path::PathBuf::from(&workspace.workspace_path);
    assert!(workspace_dir.is_dir());

    super::super::start::sweep_directory_of_unregistered_workspace(
        &state_dir, &sandbox, &workspace,
    );
    assert!(
        workspace_dir.is_dir(),
        "the directory of a workspace still in the registry must be left alone"
    );

    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn a_running_limit_reserves_a_slot_under_the_registry_lock() {
    let (state_dir, mut sandbox, mut first) = fixture("capacity");
    sandbox.limits.max_running_workspaces = Some(1);
    first.status = WorkspaceStatus::Stopped;
    let second_dir = std::path::PathBuf::from(&sandbox.workspaces_path).join("workspace-two");
    fs::create_dir_all(&second_dir).unwrap();
    let mut second = workspace_metadata(&sandbox, &second_dir, None);
    second.id = "workspace-two".to_string();
    second.name = "workspace-two".to_string();
    second.status = WorkspaceStatus::Stopped;
    crate::registry::with_registry_mut(&state_dir, |registry| {
        let entry = registry.sandboxes.get_mut(&sandbox.id).expect("sandbox");
        entry.metadata = sandbox.clone();
        entry.workspaces.insert(first.id.clone(), first.clone());
        entry.workspaces.insert(second.id.clone(), second.clone());
        Ok(())
    })
    .unwrap();

    super::super::start::mark_workspace_starting(&state_dir, &sandbox.id, &first.id)
        .expect("the first start reserves the only slot");
    let error = super::super::start::mark_workspace_starting(&state_dir, &sandbox.id, &second.id)
        .expect_err("the second start must be refused");
    assert_eq!(
        crate::error::code_of(&error),
        crate::error::ErrorCode::Conflict
    );
    assert!(error.to_string().contains("running-workspace limit"));

    let _ = fs::remove_dir_all(state_dir);
}

/// Two stopped workspaces plus a sandbox with room for both.
fn batch_fixture(
    name: &str,
) -> (
    std::path::PathBuf,
    SandboxMetadata,
    WorkspaceMetadata,
    WorkspaceMetadata,
) {
    let (state_dir, sandbox, mut first) = fixture(name);
    first.status = WorkspaceStatus::Stopped;
    let second_dir = std::path::PathBuf::from(&sandbox.workspaces_path).join("workspace-two");
    fs::create_dir_all(&second_dir).unwrap();
    let mut second = workspace_metadata(&sandbox, &second_dir, None);
    second.id = "workspace-two".to_string();
    second.name = "workspace-two".to_string();
    second.status = WorkspaceStatus::Stopped;
    crate::registry::with_registry_mut(&state_dir, |registry| {
        let entry = registry.sandboxes.get_mut(&sandbox.id).expect("sandbox");
        entry.workspaces.insert(first.id.clone(), first.clone());
        entry.workspaces.insert(second.id.clone(), second.clone());
        Ok(())
    })
    .unwrap();
    (state_dir, sandbox, first, second)
}

#[test]
fn batch_reserve_marks_every_target_starting_with_distinct_addresses() {
    let (state_dir, sandbox, first, second) = batch_fixture("reserve");
    let reserved = super::super::start::mark_workspaces_starting(
        &state_dir,
        &[(&sandbox.id, &first.id), (&sandbox.id, &second.id)],
    );
    assert_eq!(reserved.len(), 2);
    let first_ip = reserved[0].as_ref().expect("first reserves").clone();
    let second_ip = reserved[1].as_ref().expect("second reserves").clone();
    assert_ne!(first_ip, second_ip);
    crate::registry::with_registry(&state_dir, |registry| {
        let entry = registry.sandboxes.get(&sandbox.id).expect("sandbox");
        for id in [&first.id, &second.id] {
            let workspace = entry.workspaces.get(id).expect("workspace");
            assert_eq!(workspace.status, WorkspaceStatus::Starting);
            assert!(workspace.assigned_ip.is_some());
        }
        Ok(())
    })
    .unwrap();
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn batch_reserve_collects_per_item_errors_without_aborting() {
    let (state_dir, sandbox, first, _) = batch_fixture("reserve-partial");
    let reserved = super::super::start::mark_workspaces_starting(
        &state_dir,
        &[(&sandbox.id, &first.id), (&sandbox.id, "workspace-gone")],
    );
    assert!(reserved[0].is_ok());
    assert!(reserved[1].is_err());
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn batch_commit_runs_every_target_and_refuses_non_starting_ones() {
    let (state_dir, sandbox, first, second) = batch_fixture("commit");
    super::super::start::mark_workspaces_starting(
        &state_dir,
        &[(&sandbox.id, &first.id), (&sandbox.id, &second.id)],
    );
    // One target is failed before the commit, so the batch holds a Starting
    // record and a Stopped one.
    super::super::start::reset_workspaces_to_stopped(&state_dir, &[(&sandbox.id, &second.id)]);
    let mut first_prepared = first.clone();
    first_prepared.status = WorkspaceStatus::Running;
    first_prepared.runtime_pid = Some(4242);
    let mut second_prepared = second.clone();
    second_prepared.status = WorkspaceStatus::Running;
    second_prepared.runtime_pid = Some(4343);
    let committed = super::super::start::commit_started_workspaces(
        &state_dir,
        &[
            super::super::start::StartedCommit {
                sandbox_id: &sandbox.id,
                workspace_id: &first.id,
                prepared: &first_prepared,
            },
            super::super::start::StartedCommit {
                sandbox_id: &sandbox.id,
                workspace_id: &second.id,
                prepared: &second_prepared,
            },
        ],
    );
    assert_eq!(committed.len(), 2);
    let metadata = committed[0].as_ref().expect("starting target commits");
    assert_eq!(metadata.status, WorkspaceStatus::Running);
    assert_eq!(metadata.runtime_pid, Some(4242));
    assert!(committed[1].is_err(), "a stopped target must be refused");
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn batch_rollback_releases_every_reservation() {
    let (state_dir, sandbox, first, second) = batch_fixture("rollback");
    super::super::start::mark_workspaces_starting(
        &state_dir,
        &[(&sandbox.id, &first.id), (&sandbox.id, &second.id)],
    );
    super::super::start::reset_workspaces_to_stopped(
        &state_dir,
        &[(&sandbox.id, &first.id), (&sandbox.id, &second.id)],
    );
    crate::registry::with_registry(&state_dir, |registry| {
        let entry = registry.sandboxes.get(&sandbox.id).expect("sandbox");
        for id in [&first.id, &second.id] {
            assert_eq!(
                entry.workspaces.get(id).expect("workspace").status,
                WorkspaceStatus::Stopped
            );
        }
        Ok(())
    })
    .unwrap();
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn touch_many_stamps_every_listed_workspace() {
    let (state_dir, sandbox, first, second) = batch_fixture("touch");
    crate::workspace::touch_activities(
        &state_dir,
        &[
            (
                &sandbox.id,
                &first.id,
                crate::workspace::ActivityKind::Request,
            ),
            (
                &sandbox.id,
                &second.id,
                crate::workspace::ActivityKind::Request,
            ),
            (
                &sandbox.id,
                "workspace-gone",
                crate::workspace::ActivityKind::Request,
            ),
        ],
    )
    .unwrap();
    crate::registry::with_registry(&state_dir, |registry| {
        let entry = registry.sandboxes.get(&sandbox.id).expect("sandbox");
        for id in [&first.id, &second.id] {
            assert!(entry
                .workspaces
                .get(id)
                .expect("workspace")
                .last_request_at
                .is_some());
        }
        Ok(())
    })
    .unwrap();
    let _ = fs::remove_dir_all(state_dir);
}

#[test]
fn batch_create_commit_enforces_budget_and_name_conflicts_sequentially() {
    let (state_dir, mut sandbox, mut first) = fixture("create-batch-commit");
    sandbox.status = SandboxStatus::Running;
    sandbox.limits.disk_bytes = Some(100);
    first.status = WorkspaceStatus::Stopped;
    first.limits.disk_bytes = Some(60);
    let second_dir = std::path::PathBuf::from(&sandbox.workspaces_path).join("workspace-two");
    fs::create_dir_all(&second_dir).unwrap();
    let mut second = workspace_metadata(&sandbox, &second_dir, None);
    second.id = "workspace-two".to_string();
    second.name = "workspace-two".to_string();
    second.status = WorkspaceStatus::Stopped;
    second.limits.disk_bytes = Some(60);
    let mut dup = second.clone();
    dup.id = "workspace-dup".to_string();
    dup.name = first.name.clone();
    dup.limits.disk_bytes = Some(10);
    // Start from an empty sandbox: prepared records are not yet registered.
    crate::registry::with_registry_mut(&state_dir, |registry| {
        let entry = registry.sandboxes.get_mut(&sandbox.id).expect("sandbox");
        entry.metadata = sandbox.clone();
        entry.workspaces.clear();
        Ok(())
    })
    .unwrap();

    let results = crate::workspace::commit_prepared_creates(
        &state_dir,
        &[first.clone(), second.clone(), dup],
    );
    assert_eq!(results.len(), 3);
    assert!(
        results[0].is_ok(),
        "first fits the budget: {:?}",
        results[0]
    );
    assert!(
        results[1].is_err(),
        "second would exceed the 100-byte budget"
    );
    let conflict = results[2]
        .as_ref()
        .expect_err("duplicate name must conflict");
    assert_eq!(
        crate::error::code_of(conflict),
        crate::error::ErrorCode::Conflict
    );
    crate::registry::with_registry(&state_dir, |registry| {
        let entry = registry.sandboxes.get(&sandbox.id).expect("sandbox");
        assert_eq!(entry.workspaces.len(), 1);
        assert!(entry.workspaces.contains_key(&first.id));
        Ok(())
    })
    .unwrap();
    let _ = fs::remove_dir_all(state_dir);
}
