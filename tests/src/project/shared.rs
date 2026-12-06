use super::*;
use crate::project::{ProjectCatalog, ProjectQuotas, ProjectRole};

fn state_dir(label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "enclave-project-catalog-{}-{label}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&path).expect("create state dir");
    path
}

#[test]
fn the_default_project_keeps_legacy_access_until_tenancy_is_configured() {
    let state = state_dir("roles");
    let catalog = ProjectCatalog::load(&state).expect("load catalog");

    assert_eq!(
        catalog.role_for(DEFAULT_PROJECT, 0),
        Some(ProjectRole::Admin)
    );
    assert_eq!(
        catalog.role_for(DEFAULT_PROJECT, 1000),
        Some(ProjectRole::Admin)
    );

    catalog
        .create("alpha", ProjectQuotas::default(), Some(0))
        .expect("create shared project");
    assert_eq!(catalog.role_for(DEFAULT_PROJECT, 1000), None);

    catalog
        .set_role(DEFAULT_PROJECT, 1000, ProjectRole::Viewer)
        .expect("add default member");
    assert_eq!(
        catalog.role_for(DEFAULT_PROJECT, 1000),
        Some(ProjectRole::Viewer)
    );

    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn a_shared_project_creator_becomes_an_admin_and_members_keep_their_roles() {
    let state = state_dir("members");
    let catalog = ProjectCatalog::load(&state).expect("load catalog");
    let project = catalog
        .create("alpha", ProjectQuotas::default(), Some(41))
        .expect("create project");

    assert_eq!(project.members.get(&41), Some(&ProjectRole::Admin));
    assert_eq!(catalog.role_for("alpha", 41), Some(ProjectRole::Admin));
    assert_eq!(catalog.role_for("alpha", 42), None);

    catalog
        .set_role("alpha", 42, ProjectRole::Operator)
        .expect("set role");
    assert_eq!(catalog.role_for("alpha", 42), Some(ProjectRole::Operator));

    catalog.remove_role("alpha", 42).expect("remove role");
    assert_eq!(catalog.role_for("alpha", 42), None);

    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn project_names_and_duplicates_are_rejected() {
    let state = state_dir("names");
    let catalog = ProjectCatalog::load(&state).expect("load catalog");

    assert!(catalog
        .create("alpha", ProjectQuotas::default(), None)
        .is_ok());
    assert!(catalog
        .create("alpha", ProjectQuotas::default(), None)
        .is_err());
    assert!(catalog
        .create(DEFAULT_PROJECT, ProjectQuotas::default(), None)
        .is_err());
    assert!(catalog
        .create("../escape", ProjectQuotas::default(), None)
        .is_err());

    assert!(catalog.remove("alpha").expect("remove project"));
    assert!(catalog.get("alpha").is_none());

    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn the_request_quota_uses_a_one_minute_window() {
    let state = state_dir("requests");
    let catalog = ProjectCatalog::load(&state).expect("load catalog");
    catalog
        .create(
            "alpha",
            ProjectQuotas {
                max_requests_per_minute: Some(2),
                ..ProjectQuotas::default()
            },
            Some(0),
        )
        .expect("create project");

    assert!(catalog.check_request("alpha"));
    assert!(catalog.check_request("alpha"));
    assert!(!catalog.check_request("alpha"));
    assert_eq!(catalog.total_requests("alpha"), 2);

    let _ = std::fs::remove_dir_all(state);
}

#[test]
fn roles_separate_reads_from_mutations_and_project_administration() {
    assert!(ProjectRole::Viewer.allows("sandbox.list"));
    assert!(ProjectRole::Viewer.allows("workspace.logs"));
    assert!(ProjectRole::Viewer.allows("audit.list"));
    assert!(ProjectRole::Viewer.allows("audit.verify"));
    assert!(!ProjectRole::Viewer.allows("workspace.exec"));
    assert!(ProjectRole::Operator.allows("workspace.exec"));
    assert!(ProjectRole::Operator.allows("project.get"));
    assert!(!ProjectRole::Operator.allows("project.role"));
    assert!(!ProjectRole::Operator.allows("policy.allow"));
    assert!(ProjectRole::Operator.allows("audit.verify"));
    assert!(ProjectRole::Admin.allows("project.role"));
    assert!(ProjectRole::Admin.allows("workspace.exec"));
}

#[test]
fn network_grants_split_by_scope() {
    assert!(ProjectRole::Viewer.allows("network.read"));
    assert!(ProjectRole::Viewer.allows("network.validate"));
    assert!(!ProjectRole::Viewer.allows("network.write.workspace"));
    assert!(ProjectRole::Operator.allows("network.read"));
    assert!(ProjectRole::Operator.allows("network.write.workspace"));
    assert!(ProjectRole::Operator.allows("network.lists.write"));
    assert!(ProjectRole::Operator.allows("network.mode.set"));
    assert!(!ProjectRole::Operator.allows("network.write.project"));
    assert!(!ProjectRole::Operator.allows("network.write.system"));
    assert!(!ProjectRole::Operator.allows("network.ca.manage"));
    assert!(ProjectRole::Admin.allows("network.write.system"));
    assert!(ProjectRole::Admin.allows("network.ca.manage"));
}

#[test]
fn the_catalog_reloads_membership_and_quotas_from_disk() {
    let state = state_dir("reload");
    {
        let catalog = ProjectCatalog::load(&state).expect("load catalog");
        catalog
            .create(
                "alpha",
                ProjectQuotas {
                    max_workspaces: Some(3),
                    max_running_workspaces: Some(2),
                    max_requests_per_minute: Some(30),
                    max_memory_bytes: Some(256 * 1024 * 1024),
                    max_disk_bytes: Some(128 * 1024 * 1024),
                    max_cpu_percent: Some(150.0),
                    max_processes: Some(64),
                    max_snapshots: Some(8),
                    max_templates: Some(4),
                },
                Some(0),
            )
            .expect("create project");
        catalog
            .set_role("alpha", 1001, ProjectRole::Operator)
            .expect("set role");
    }

    let catalog = ProjectCatalog::load(&state).expect("reload catalog");
    let project = catalog.get("alpha").expect("reloaded project");
    assert_eq!(project.quotas.max_workspaces, Some(3));
    assert_eq!(project.quotas.max_running_workspaces, Some(2));
    assert_eq!(project.quotas.max_requests_per_minute, Some(30));
    assert_eq!(catalog.role_for("alpha", 1001), Some(ProjectRole::Operator));

    let _ = std::fs::remove_dir_all(state);
}
